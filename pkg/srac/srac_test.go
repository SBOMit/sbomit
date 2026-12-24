package srac_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/protobom/protobom/pkg/sbom"
	"github.com/sbomit/sbomit/internal/testsrac"
	"github.com/sbomit/sbomit/pkg/srac"
)

var now = time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

func policy(f testsrac.Fixture) srac.Policy {
	return srac.Policy{KeyPEM: f.Key, SystemURI: testsrac.System, MaxAge: 24 * time.Hour, Now: now}
}

func TestCorrelationOutcomes(t *testing.T) {
	cases := []struct {
		name, status string
		change       func(*testsrac.Fixture, *srac.Policy)
	}{
		{"match", "matched", func(*testsrac.Fixture, *srac.Policy) {}},
		{"wrong-key", "invalid", func(f *testsrac.Fixture, p *srac.Policy) { p.KeyPEM = testsrac.New(now).Key }},
		{"missing-key", "invalid", func(f *testsrac.Fixture, p *srac.Policy) { p.KeyPEM = nil }},
		{"private-key-rejected", "invalid", func(f *testsrac.Fixture, p *srac.Policy) { p.KeyPEM = []byte("-----BEGIN PRIVATE KEY-----") }},
		{"product-mismatch", "invalid", func(f *testsrac.Fixture, p *srac.Policy) { p.SystemURI = "https://example.invalid/another-product" }},
		{"zero-age", "invalid", func(f *testsrac.Fixture, p *srac.Policy) { p.MaxAge = 0 }},
		{"unsupported-predicate", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Statement["predicateType"] = "https://example.invalid/unknown/v2"
		}},
		{"unsupported-statement", "invalid", func(f *testsrac.Fixture, p *srac.Policy) { f.Statement["_type"] = "https://in-toto.io/Statement/v0.1" }},
		{"schema-missing-field", "invalid", func(f *testsrac.Fixture, p *srac.Policy) { delete(f.Predicate(), "evidence") }},
		{"schema-invalid-outcome", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Predicate()["outcome"].(map[string]interface{})["value"] = "automaticApproval"
		}},
		{"pending-review", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Predicate()["review"].(map[string]interface{})["status"] = "pending"
		}},
		{"completed-review-no-reviewer", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			delete(f.Predicate()["review"].(map[string]interface{}), "reviewer")
		}},
		{"future-assessment", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Predicate()["assessedAt"] = now.Add(time.Hour).Format(time.RFC3339)
		}},
		{"future-review", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Predicate()["review"].(map[string]interface{})["reviewedAt"] = now.Add(time.Hour).Format(time.RFC3339)
		}},
		{"review-before-assessment", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Predicate()["review"].(map[string]interface{})["reviewedAt"] = now.Add(-2 * time.Hour).Format(time.RFC3339)
		}},
		{"stale", "stale", func(f *testsrac.Fixture, p *srac.Policy) { p.MaxAge = 30 * time.Minute }},
		{"empty-subjects", "invalid", func(f *testsrac.Fixture, p *srac.Policy) { f.Statement["subject"] = []interface{}{} }},
		{"duplicate-subject", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Statement["subject"] = append(f.Subjects(), f.Subjects()[0])
		}},
		{"no-package", "unmatched", func(f *testsrac.Fixture, p *srac.Policy) { f.Document.NodeList.Nodes = f.Document.NodeList.Nodes[:1] }},
		{"ambiguous-package", "ambiguous", func(f *testsrac.Fixture, p *srac.Policy) {
			n := f.Document.NodeList.Nodes[1]
			f.Document.NodeList.AddNode(&sbom.Node{Id: "duplicate", Type: n.Type, Version: n.Version, Identifiers: n.Identifiers, Hashes: n.Hashes})
		}},
		{"missing-digest", "unmatched", func(f *testsrac.Fixture, p *srac.Policy) { f.Document.NodeList.Nodes[1].Hashes = nil }},
		{"conflicting-digest", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Document.NodeList.Nodes[1].Hashes[int32(sbom.HashAlgorithm_SHA256)] = strings.Repeat("b", 64)
		}},
		{"version-conflict", "invalid", func(f *testsrac.Fixture, p *srac.Policy) { f.Document.NodeList.Nodes[1].Version = "2.0.0" }},
		{"file-not-package", "unmatched", func(f *testsrac.Fixture, p *srac.Policy) { f.Document.NodeList.Nodes[1].Type = sbom.Node_FILE }},
		{"qualifier-not-stripped", "unmatched", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Subjects()[0].(map[string]interface{})["name"] = testsrac.PURL + "?arch=arm64"
		}},
		{"case-not-folded", "unmatched", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Subjects()[0].(map[string]interface{})["name"] = "pkg:generic/Synthetic-srac-component@1.0.0"
		}},
		{"no-version", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Subjects()[0].(map[string]interface{})["name"] = "pkg:generic/synthetic-srac-component"
		}},
		{"extra-digest-unsupported", "invalid", func(f *testsrac.Fixture, p *srac.Policy) {
			f.Subjects()[0].(map[string]interface{})["digest"].(map[string]interface{})["sha512"] = strings.Repeat("b", 128)
		}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			f := testsrac.New(now)
			p := policy(f)
			tt.change(&f, &p)
			r, err := srac.Correlate(f.Envelope(), f.Document, p)
			if (err == nil) != (tt.status == "matched") {
				t.Fatalf("unexpected error: %v; report %+v", err, r)
			}
			found := false
			for _, res := range r.Results {
				if res.Status == tt.status {
					found = true
				}
			}
			if !found {
				t.Fatalf("wanted %s: %+v", tt.status, r)
			}
			for _, n := range f.Document.NodeList.Nodes {
				if len(n.ExternalReferences) > 0 {
					t.Fatal("correlation mutated inventory")
				}
			}
			if tt.status == "matched" {
				if !r.SignatureVerified || !r.Accepted || r.SignerKeyID == "" {
					t.Fatalf("unverified success: %+v", r)
				}
				if err := srac.AddReferences(f.Document, r, "assertion.dsse.json"); err != nil {
					t.Fatal(err)
				}
				refs := f.Document.NodeList.Nodes[1].ExternalReferences
				if len(refs) != 1 || refs[0].Hashes[int32(sbom.HashAlgorithm_SHA256)] != srac.SHA256(f.Envelope()) {
					t.Fatal("reference lacks original envelope digest")
				}
			} else if err := srac.AddReferences(f.Document, r, "x"); err == nil {
				t.Fatal("rejected report added references")
			}
		})
	}
}

func TestEnvelopeAndJSONRejections(t *testing.T) {
	f := testsrac.New(now)
	valid := f.Envelope()
	var env map[string]interface{}
	if err := json.Unmarshal(valid, &env); err != nil {
		t.Fatal(err)
	}
	env["signatures"] = []interface{}{}
	unsigned, _ := json.Marshal(env)
	payload, _ := json.Marshal(f.Statement)
	key := string('"') + "_type" + string('"') + ":"
	duplicate := bytes.Replace(payload, []byte(key), []byte(key+string('"')+"different"+string('"')+","+key), 1)
	cases := map[string][]byte{
		"malformed": []byte("{"), "unsigned": unsigned,
		"tampered":                bytes.Replace(valid, []byte("application/vnd.in-toto+json"), []byte("application/json"), 1),
		"duplicate-statement-key": f.Sign(duplicate),
		"trailing-statement":      f.Sign(append(payload, []byte(" {}")...)),
		"duplicate-envelope-key":  append([]byte("{"+string('"')+"payloadType"+string('"')+":"+string('"')+"invalid"+string('"')+","), valid[1:]...),
		"oversized":               bytes.Repeat([]byte(" "), srac.MaxInputBytes+1),
		"null-statement":          f.Sign([]byte("null")),
		"overdeep":                f.Sign([]byte(strings.Repeat("[", 66) + strings.Repeat("]", 66))),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			r, err := srac.Correlate(data, f.Document, policy(f))
			if err == nil || r.Accepted {
				t.Fatalf("accepted invalid envelope: %+v", r)
			}
		})
	}
	// A changed signed payload must fail even if the envelope is otherwise valid.
	var raw struct {
		PayloadType string          `json:"payloadType"`
		Payload     string          `json:"payload"`
		Signatures  json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(valid, &raw); err != nil {
		t.Fatal(err)
	}
	other := testsrac.New(now)
	var otherRaw map[string]interface{}
	_ = json.Unmarshal(other.Envelope(), &otherRaw)
	env = map[string]interface{}{"payloadType": raw.PayloadType, "payload": raw.Payload, "signatures": otherRaw["signatures"]}
	changed, _ := json.Marshal(env)
	if r, err := srac.Correlate(changed, f.Document, policy(f)); err == nil || r.SignatureVerified {
		t.Fatal("accepted foreign signature")
	}
}

func TestReportDeterminismAndAllOrNothing(t *testing.T) {
	f := testsrac.New(now)
	other := map[string]interface{}{"name": "pkg:generic/z-missing@1", "digest": map[string]interface{}{"sha256": testsrac.Digest}}
	f.Statement["subject"] = append(f.Subjects(), other)
	data := f.Envelope()
	a, err := srac.Correlate(data, f.Document, policy(f))
	if err == nil {
		t.Fatal("partial acceptance")
	}
	b, _ := srac.Correlate(data, f.Document, policy(f))
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	if !bytes.Equal(x, y) {
		t.Fatal("non-deterministic report")
	}
	if a.Results[0].Status != "matched" || a.Results[1].Status != "unmatched" {
		t.Fatalf("unexpected results: %+v", a.Results)
	}
	if err := srac.AddReferences(f.Document, a, "x"); err == nil {
		t.Fatal("partial result emitted links")
	}
}
