// Package srac verifies and correlates the experimental upstream Safety Context
// predicate. It preserves authored decisions; it never makes safety decisions.
package srac

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	packageurl "github.com/package-url/packageurl-go"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/santhosh-tekuri/jsonschema/v5"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

const PredicateType = "https://in-toto.io/attestation/safety-context/v0.1"
const PayloadType = "application/vnd.in-toto+json"
const MaxInputBytes = 8 << 20

//go:embed safety-context.schema.json
var schemaJSON string

var predicateSchema = func() *jsonschema.Schema {
	c := jsonschema.NewCompiler()
	c.LoadURL = func(string) (io.ReadCloser, error) { return nil, fmt.Errorf("remote schema retrieval disabled") }
	if err := c.AddResource("urn:sbomit:safety-context", strings.NewReader(schemaJSON)); err != nil {
		panic(err)
	}
	return c.MustCompile("urn:sbomit:safety-context")
}()

type Policy struct {
	// KeyPEM is one explicitly trusted Ed25519 PKIX public key (PUBLIC KEY).
	KeyPEM []byte
	// SystemURI must exactly match the authored product configuration URI.
	SystemURI string
	// MaxAge bounds assessedAt and reviewedAt; Now is injected for reproducibility.
	MaxAge time.Duration
	Now    time.Time
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type Result struct {
	Subject string   `json:"subject,omitempty"`
	SHA256  string   `json:"sha256,omitempty"`
	Status  string   `json:"status"`
	Reason  string   `json:"reason"`
	Rule    string   `json:"rule,omitempty"`
	NodeIDs []string `json:"nodeIds,omitempty"`
}

type Report struct {
	Version           string   `json:"version"`
	PredicateType     string   `json:"predicateType"`
	AssertionSHA256   string   `json:"assertionSHA256"`
	SignatureVerified bool     `json:"signatureVerified"`
	SignerKeyID       string   `json:"signerKeyId,omitempty"`
	SystemURI         string   `json:"systemURI"`
	EvaluatedAt       string   `json:"evaluatedAt"`
	MaxAge            string   `json:"maxAge"`
	AssessmentID      string   `json:"assessmentId,omitempty"`
	Results           []Result `json:"results"`
	Accepted          bool     `json:"accepted"`
	// OutputSHA256 binds the report to exact output bytes. The report is unsigned.
	OutputSHA256 string `json:"outputSHA256,omitempty"`
	Artifact     string `json:"artifact,omitempty"`
}

func SHA256(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

// Correlate verifies the signature and schema before inspecting subjects.
// On rejection it returns a report and an error. No document is modified.
func Correlate(data []byte, doc *sbom.Document, policy Policy) (*Report, error) {
	r := &Report{Version: "sbomit-srac-report/v1", PredicateType: PredicateType,
		AssertionSHA256: SHA256(data), SystemURI: policy.SystemURI,
		EvaluatedAt: policy.Now.UTC().Format(time.RFC3339Nano), MaxAge: policy.MaxAge.String(), Results: []Result{}}
	fail := func(status, reason string) (*Report, error) {
		r.Results = append(r.Results, Result{Status: status, Reason: reason})
		return r, fmt.Errorf("SRAC %s: %s", status, reason)
	}
	if policy.Now.IsZero() || policy.MaxAge <= 0 || strings.TrimSpace(policy.SystemURI) == "" {
		return fail("invalid", "explicit system URI, positive maximum age and evaluation time are required")
	}
	if _, err := decodeJSON(data); err != nil {
		return fail("invalid", "invalid envelope JSON: "+err.Error())
	}
	var env dsse.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return fail("invalid", "invalid DSSE envelope")
	}
	if env.PayloadType != PayloadType {
		return fail("invalid", "unsupported DSSE payload type")
	}
	block, rest := pem.Decode(policy.KeyPEM)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return fail("invalid", "expected exactly one PKIX PUBLIC KEY PEM block")
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fail("invalid", "invalid public key")
	}
	key, ok := public.(ed25519.PublicKey)
	if !ok {
		return fail("invalid", "only Ed25519 public keys are supported")
	}
	v := verifier{key}
	ev, err := dsse.NewEnvelopeVerifier(v)
	if err != nil {
		return fail("invalid", err.Error())
	}
	accepted, err := ev.Verify(context.Background(), &env)
	if err != nil {
		return fail("invalid", "signature does not verify against the trusted key")
	}
	r.SignatureVerified = true
	r.SignerKeyID = accepted[0].KeyID
	payload, err := env.DecodeB64Payload()
	if err != nil {
		return fail("invalid", "invalid payload encoding")
	}
	value, err := decodeJSON(payload)
	if err != nil {
		return fail("invalid", "invalid statement JSON: "+err.Error())
	}
	var statement struct {
		Type          string          `json:"_type"`
		PredicateType string          `json:"predicateType"`
		Subject       []Subject       `json:"subject"`
		Predicate     json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(payload, &statement); err != nil {
		return fail("invalid", "invalid statement structure")
	}
	if statement.Type != "https://in-toto.io/Statement/v1" || statement.PredicateType != PredicateType {
		return fail("invalid", "unsupported statement or predicate version")
	}
	object, ok := value.(map[string]interface{})
	if !ok {
		return fail("invalid", "statement must be an object")
	}
	if err := predicateSchema.Validate(object["predicate"]); err != nil {
		return fail("invalid", "predicate schema validation failed: "+err.Error())
	}
	var predicate struct {
		AssessmentID string    `json:"assessmentId"`
		AssessedAt   time.Time `json:"assessedAt"`
		Context      struct {
			System struct {
				URI string `json:"uri"`
			} `json:"system"`
		} `json:"context"`
		Review struct {
			Status     string    `json:"status"`
			ReviewedAt time.Time `json:"reviewedAt"`
		} `json:"review"`
	}
	if err := json.Unmarshal(statement.Predicate, &predicate); err != nil {
		return fail("invalid", "invalid predicate dates")
	}
	r.AssessmentID = predicate.AssessmentID
	if predicate.Context.System.URI != policy.SystemURI {
		return fail("invalid", "product configuration URI does not match policy")
	}
	if predicate.Review.Status != "completed" {
		return fail("invalid", "review must be completed")
	}
	if predicate.AssessedAt.After(policy.Now) || predicate.Review.ReviewedAt.After(policy.Now) || predicate.Review.ReviewedAt.Before(predicate.AssessedAt) {
		return fail("invalid", "assessment/review chronology is invalid or in the future")
	}
	if policy.Now.Sub(predicate.AssessedAt) > policy.MaxAge || policy.Now.Sub(predicate.Review.ReviewedAt) > policy.MaxAge {
		return fail("stale", "assessment or review exceeds maximum age")
	}
	if len(statement.Subject) == 0 {
		return fail("invalid", "at least one component subject is required")
	}
	if doc == nil || doc.NodeList == nil {
		return fail("invalid", "missing component inventory")
	}
	ids := map[string]bool{}
	packagesByPURL := map[string][]*sbom.Node{}
	for _, n := range doc.NodeList.Nodes {
		if n == nil {
			continue
		}
		if n.Id == "" || ids[n.Id] {
			return fail("invalid", "inventory contains missing or duplicate node IDs")
		}
		ids[n.Id] = true
		if n.Type == sbom.Node_PACKAGE && n.Purl() != "" {
			packagesByPURL[string(n.Purl())] = append(packagesByPURL[string(n.Purl())], n)
		}
	}
	subjects := append([]Subject(nil), statement.Subject...)
	sort.Slice(subjects, func(i, j int) bool { return subjects[i].Name < subjects[j].Name })
	seen := map[string]bool{}
	for _, s := range subjects {
		result := Result{Subject: s.Name, SHA256: s.Digest["sha256"], Status: "invalid", Rule: "exact-versioned-purl+sha256"}
		p, err := packageurl.FromString(s.Name)
		switch {
		case err != nil || p.Version == "" || p.ToString() != s.Name:
			result.Reason = "subject must be a canonical versioned PURL"
		case len(s.Digest) != 1 || !validSHA256(s.Digest["sha256"]):
			result.Reason = "subject must contain exactly one lowercase SHA-256 digest"
		case seen[s.Name]:
			result.Reason = "duplicate subject"
		default:
			seen[s.Name] = true
			candidates := packagesByPURL[s.Name]
			switch len(candidates) {
			case 0:
				result.Status, result.Reason = "unmatched", "no package has the exact PURL"
			case 1:
				n := candidates[0]
				if n.Id == "" || n.Version != p.Version {
					result.Reason = "package identity or version conflicts with PURL"
				} else if n.Hashes[int32(sbom.HashAlgorithm_SHA256)] == "" {
					result.Status, result.Reason = "unmatched", "package has no artifact SHA-256 evidence"
				} else if n.Hashes[int32(sbom.HashAlgorithm_SHA256)] != s.Digest["sha256"] {
					result.Reason = "artifact SHA-256 conflicts with assertion"
				} else {
					result.Status, result.Reason = "matched", "unique package and artifact digest match"
					result.NodeIDs = []string{n.Id}
				}
			default:
				result.Status, result.Reason = "ambiguous", "multiple packages have the exact PURL"
				for _, n := range candidates {
					result.NodeIDs = append(result.NodeIDs, n.Id)
				}
				sort.Strings(result.NodeIDs)
			}
		}
		r.Results = append(r.Results, result)
	}
	r.Accepted = true
	for _, result := range r.Results {
		if result.Status != "matched" {
			r.Accepted = false
		}
	}
	if !r.Accepted {
		return r, fmt.Errorf("SRAC correlation rejected; see correlation report")
	}
	return r, nil
}

func validSHA256(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

type verifier struct{ key ed25519.PublicKey }

func (v verifier) Public() crypto.PublicKey { return v.key }
func (v verifier) KeyID() (string, error)   { return dsse.SHA256KeyID(v.key) }
func (v verifier) Verify(_ context.Context, data, sig []byte) error {
	if !ed25519.Verify(v.key, data, sig) {
		return fmt.Errorf("invalid Ed25519 signature")
	}
	return nil
}

// AddReferences attaches links only after the entire assertion is accepted.
func AddReferences(doc *sbom.Document, r *Report, artifactURI string) error {
	if r == nil || !r.Accepted || !r.SignatureVerified {
		return fmt.Errorf("SRAC report is not accepted")
	}
	ids := map[string]bool{}
	for _, result := range r.Results {
		for _, id := range result.NodeIDs {
			ids[id] = true
		}
	}
	for _, n := range doc.NodeList.Nodes {
		if n != nil && ids[n.Id] {
			n.ExternalReferences = append(n.ExternalReferences, &sbom.ExternalReference{
				Type: sbom.ExternalReference_OTHER, Url: artifactURI,
				Comment: "SRAC signed assertion; sha256:" + r.AssertionSHA256,
				Hashes:  map[int32]string{int32(sbom.HashAlgorithm_SHA256): r.AssertionSHA256},
			})
		}
	}
	return nil
}

// Reject duplicate JSON keys, excessive depth and trailing values rather than
// letting different parsers interpret signed data differently.
func decodeJSON(data []byte) (interface{}, error) {
	if len(data) > MaxInputBytes {
		return nil, fmt.Errorf("input exceeds 8 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var walk func(int) (interface{}, error)
	walk = func(depth int) (interface{}, error) {
		if depth > 64 {
			return nil, fmt.Errorf("JSON nesting exceeds 64")
		}
		token, err := d.Token()
		if err != nil {
			return nil, err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return token, nil
		}
		switch delim {
		case '{':
			out := map[string]interface{}{}
			for d.More() {
				keyToken, err := d.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, fmt.Errorf("invalid object key")
				}
				if _, exists := out[key]; exists {
					return nil, fmt.Errorf("duplicate JSON key %q", key)
				}
				val, err := walk(depth + 1)
				if err != nil {
					return nil, err
				}
				out[key] = val
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return out, nil
		case '[':
			out := []interface{}{}
			for d.More() {
				val, err := walk(depth + 1)
				if err != nil {
					return nil, err
				}
				out = append(out, val)
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return out, nil
		default:
			return nil, fmt.Errorf("unexpected delimiter")
		}
	}
	val, err := walk(0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing or malformed JSON")
	}
	return val, nil
}
