// Package testsrac supplies explicitly synthetic signed test data.
package testsrac

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"time"

	"github.com/protobom/protobom/pkg/sbom"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

const PURL = "pkg:generic/synthetic-srac-component@1.0.0"
const System = "https://example.invalid/synthetic-product/revision/1"

var Digest = strings.Repeat("a", 64)

type Fixture struct {
	Key       []byte
	Private   ed25519.PrivateKey
	Statement map[string]interface{}
	Document  *sbom.Document
}

func New(now time.Time) Fixture {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	when := now.UTC().Add(-time.Hour).Format(time.RFC3339)
	f := Fixture{Key: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), Private: priv,
		Statement: map[string]interface{}{
			"_type":         "https://in-toto.io/Statement/v1",
			"predicateType": "https://in-toto.io/attestation/safety-context/v0.1",
			"subject":       []interface{}{map[string]interface{}{"name": PURL, "digest": map[string]interface{}{"sha256": Digest}}},
			"predicate": map[string]interface{}{
				"assessmentId": "https://example.invalid/synthetic-assessment/1",
				"assessedAt":   when,
				"context":      map[string]interface{}{"system": map[string]interface{}{"uri": System}, "intendedUse": "Synthetic test only", "assumptions": []interface{}{}},
				"outcome":      map[string]interface{}{"value": "relevant", "rationale": "Synthetic example; no engineering decision"},
				"review":       map[string]interface{}{"status": "completed", "reviewedAt": when, "reviewer": map[string]interface{}{"uri": "https://example.invalid/synthetic-reviewer"}},
				"evidence":     []interface{}{},
				"sources":      []interface{}{},
			}}, Document: sbom.NewDocument()}
	f.Document.NodeList.AddRootNode(&sbom.Node{Id: "synthetic-root", Type: sbom.Node_PACKAGE, Name: "synthetic-product", Version: "1"})
	f.Document.NodeList.AddNode(&sbom.Node{Id: "synthetic-component", Type: sbom.Node_PACKAGE, Name: "synthetic-srac-component", Version: "1.0.0",
		Identifiers: map[int32]string{int32(sbom.SoftwareIdentifierType_PURL): PURL},
		Hashes:      map[int32]string{int32(sbom.HashAlgorithm_SHA256): Digest}})
	return f
}

func (f Fixture) Predicate() map[string]interface{} {
	return f.Statement["predicate"].(map[string]interface{})
}
func (f Fixture) Subjects() []interface{} { return f.Statement["subject"].([]interface{}) }
func (f Fixture) Envelope() []byte {
	payload, err := json.Marshal(f.Statement)
	if err != nil {
		panic(err)
	}
	return f.Sign(payload)
}
func (f Fixture) Sign(payload []byte) []byte {
	keyID, err := dsse.SHA256KeyID(f.Private.Public())
	if err != nil {
		panic(err)
	}
	signature := ed25519.Sign(f.Private, dsse.PAE("application/vnd.in-toto+json", payload))
	data, err := json.MarshalIndent(dsse.Envelope{PayloadType: "application/vnd.in-toto+json", Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []dsse.Signature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(signature)}}}, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(data, '\n')
}
