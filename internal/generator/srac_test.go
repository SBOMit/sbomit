package generator

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/reader"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/protobom/protobom/pkg/writer"
	"github.com/sbomit/sbomit/internal/testsrac"
	"github.com/sbomit/sbomit/pkg/resolve"
	"github.com/sbomit/sbomit/pkg/srac"
)

func TestSRACCorrelatesWitnessResolvedInventory(t *testing.T) {
	dir := t.TempDir()
	witness := filepath.Join("..", "..", "test", "orjson_witness.json")
	data, err := os.ReadFile(witness)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := resolve.Resolve(data, resolve.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var purl, digest string
	for _, pkg := range resolved.Packages {
		for _, d := range pkg.Digests {
			if d.Algorithm == "sha256" {
				purl, digest = pkg.PURL, d.Value
				break
			}
		}
		if digest != "" {
			break
		}
	}
	if digest == "" {
		t.Fatal("real Witness fixture did not resolve an artifact digest")
	}
	f := testsrac.New(time.Now())
	subject := f.Subjects()[0].(map[string]interface{})
	subject["name"] = purl
	subject["digest"] = map[string]interface{}{"sha256": digest}
	assertionPath, keyPath := filepath.Join(dir, "assertion.json"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(assertionPath, f.Envelope(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, f.Key, 0600); err != nil {
		t.Fatal(err)
	}
	opts := DefaultOptions()
	opts.OutputPath = filepath.Join(dir, "out.spdx.json")
	opts.SRAC = &SRACOptions{File: assertionPath, Key: keyPath, SystemURI: testsrac.System, MaxAge: 24 * time.Hour}
	if _, err := New(opts).GenerateFromFile(witness); err != nil {
		t.Fatal(err)
	}
	reportBytes, err := os.ReadFile(opts.OutputPath + ".srac-report.json")
	if err != nil {
		t.Fatal(err)
	}
	var report srac.Report
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		t.Fatal(err)
	}
	if !report.Accepted || report.Results[0].Subject != purl || report.Results[0].SHA256 != digest {
		t.Fatalf("incorrect Witness match: %+v", report)
	}
}

func sracGenerator(t *testing.T, format string) (*Generator, testsrac.Fixture, []byte) {
	t.Helper()
	dir := t.TempDir()
	f := testsrac.New(time.Now())
	envelope := f.Envelope()
	for name, data := range map[string][]byte{"assertion.json": envelope, "trusted.pem": f.Key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	catalog := filepath.Join(dir, "catalog.json")
	if err := writer.New().WriteFileWithOptions(f.Document, catalog, &writer.Options{Format: formats.CDX15JSON}); err != nil {
		t.Fatal(err)
	}
	opts := DefaultOptions()
	opts.CatalogFile = catalog
	opts.OutputFormat = format
	opts.OutputPath = filepath.Join(dir, "out.json")
	opts.SRAC = &SRACOptions{File: filepath.Join(dir, "assertion.json"), Key: filepath.Join(dir, "trusted.pem"), SystemURI: testsrac.System, MaxAge: 24 * time.Hour}
	return New(opts), f, envelope
}

func TestSRACOutputFormats(t *testing.T) {
	for _, format := range []string{"spdx23", "cdx14", "cdx15"} {
		t.Run(format, func(t *testing.T) {
			g, _, envelope := sracGenerator(t, format)
			if _, err := g.GenerateFromAttestations(nil); err != nil {
				t.Fatal(err)
			}
			output, err := os.ReadFile(g.opts.OutputPath)
			if err != nil {
				t.Fatal(err)
			}
			preserved, err := os.ReadFile(g.opts.OutputPath + ".srac.dsse.json")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(envelope, preserved) {
				t.Fatal("original signed bytes were modified")
			}
			data, err := os.ReadFile(g.opts.OutputPath + ".srac-report.json")
			if err != nil {
				t.Fatal(err)
			}
			var report srac.Report
			if err := json.Unmarshal(data, &report); err != nil {
				t.Fatal(err)
			}
			if !report.Accepted || !report.SignatureVerified || report.OutputSHA256 != srac.SHA256(output) || report.AssertionSHA256 != srac.SHA256(envelope) {
				t.Fatalf("missing binding: %+v", report)
			}
			if !bytes.Contains(output, []byte(report.Artifact)) || !bytes.Contains(output, []byte(report.AssertionSHA256)) {
				t.Fatal("serialized SBOM lost assertion URI or digest")
			}
			var bom map[string]interface{}
			if err := json.Unmarshal(output, &bom); err != nil {
				t.Fatal(err)
			}
			if format == "spdx23" {
				found := false
				for _, p := range bom["packages"].([]interface{}) {
					refs, _ := p.(map[string]interface{})["externalRefs"].([]interface{})
					for _, v := range refs {
						ref := v.(map[string]interface{})
						if ref["referenceLocator"] == report.Artifact {
							found = true
							if ref["referenceType"] != srac.PredicateType || ref["referenceCategory"] != "OTHER" {
								t.Fatalf("invalid SPDX reference: %+v", ref)
							}
							if ref["comment"] != "SRAC signed assertion; sha256:"+report.AssertionSHA256 {
								t.Fatal("SPDX digest comment missing")
							}
						}
					}
				}
				if !found {
					t.Fatal("missing SPDX reference")
				}
			} else {
				found := false
				for _, c := range bom["components"].([]interface{}) {
					refs, _ := c.(map[string]interface{})["externalReferences"].([]interface{})
					for _, v := range refs {
						ref := v.(map[string]interface{})
						if ref["url"] == report.Artifact {
							found = true
							hashes := ref["hashes"].([]interface{})
							hash := hashes[0].(map[string]interface{})
							if ref["type"] != "other" || hash["alg"] != "SHA-256" || hash["content"] != report.AssertionSHA256 {
								t.Fatalf("invalid CycloneDX reference: %+v", ref)
							}
						}
					}
				}
				if !found {
					t.Fatal("missing CycloneDX reference")
				}
			}
			if _, err := reader.New().ParseFile(g.opts.OutputPath); err != nil {
				t.Fatalf("cannot read emitted SBOM: %v", err)
			}
		})
	}
}

func TestSRACRejectedRunPreservesDiagnosticsWithoutSBOM(t *testing.T) {
	for _, status := range []string{"stale", "invalid", "unmatched", "ambiguous"} {
		t.Run(status, func(t *testing.T) {
			g, f, _ := sracGenerator(t, "cdx15")
			switch status {
			case "stale":
				g.opts.SRAC.MaxAge = time.Second
			case "invalid":
				g.opts.SRAC.SystemURI = "https://example.invalid/wrong-product"
			case "unmatched":
				f.Subjects()[0].(map[string]interface{})["name"] = "pkg:generic/missing@1.0.0"
			case "ambiguous":
				duplicate := f.Document.NodeList.Nodes[1]
				f.Document.NodeList.AddNode(&sbom.Node{Id: "another-id", Type: duplicate.Type, Name: duplicate.Name, Version: duplicate.Version, Identifiers: duplicate.Identifiers, Hashes: duplicate.Hashes})
				if err := writer.New().WriteFileWithOptions(f.Document, g.opts.CatalogFile, &writer.Options{Format: formats.CDX15JSON}); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(g.opts.SRAC.File, f.Envelope(), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := g.GenerateFromAttestations(nil); err == nil {
				t.Fatal("accepted rejected correlation")
			}
			if _, err := os.Stat(g.opts.OutputPath); !os.IsNotExist(err) {
				t.Fatal("rejected correlation wrote SBOM")
			}
			raw, err := os.ReadFile(g.opts.OutputPath + ".srac-report.json")
			if err != nil {
				t.Fatal(err)
			}
			var report srac.Report
			if err := json.Unmarshal(raw, &report); err != nil {
				t.Fatal(err)
			}
			if report.Accepted || report.OutputSHA256 != "" || report.Results[0].Status != status {
				t.Fatalf("invalid rejection report: %+v", report)
			}
			preserved, err := os.ReadFile(g.opts.OutputPath + ".srac.dsse.json")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(preserved, f.Envelope()) {
				t.Fatal("failed run changed envelope")
			}
		})
	}
}

func TestSRACDoesNotOverwriteInputsOrPriorOutputs(t *testing.T) {
	for _, target := range []string{"output", "envelope", "report", "input", "hardlink"} {
		t.Run(target, func(t *testing.T) {
			g, _, original := sracGenerator(t, "spdx23")
			protected := g.opts.OutputPath
			switch target {
			case "envelope":
				protected += ".srac.dsse.json"
			case "report":
				protected += ".srac-report.json"
			case "input":
				g.opts.OutputPath = g.opts.SRAC.File
				protected = g.opts.SRAC.File
			case "hardlink":
				if err := os.Link(g.opts.SRAC.File, protected); err != nil {
					t.Skip(err)
				}
			}
			if target != "input" && target != "hardlink" {
				if err := os.WriteFile(protected, []byte("previous output"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(protected)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := g.GenerateFromAttestations(nil); err == nil {
				t.Fatal("overwrote existing destination")
			}
			after, err := os.ReadFile(protected)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("modified protected file")
			}
			input, err := os.ReadFile(g.opts.SRAC.File)
			if err != nil || !bytes.Equal(input, original) {
				t.Fatal("modified input envelope")
			}
		})
	}
}

func TestSRACPublicationRollback(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first")
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	err := writeNewFiles([]outputFile{{first, []byte("new")}, {existing, []byte("bad")}})
	if err == nil {
		t.Fatal("overwrote existing file")
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatal("left partial publication")
	}
	data, _ := os.ReadFile(existing)
	if string(data) != "keep" {
		t.Fatal("overwrote existing data")
	}
}

func TestSRACRejectsDestructiveMerge(t *testing.T) {
	for _, conflict := range []string{"purl", "hash", "version", "id"} {
		t.Run(conflict, func(t *testing.T) {
			f := testsrac.New(time.Now())
			a := testsrac.New(time.Now()).Document
			switch conflict {
			case "purl":
				a.NodeList.Nodes[1].Identifiers[int32(sbom.SoftwareIdentifierType_PURL)] = testsrac.PURL + "?arch=arm64"
			case "hash":
				a.NodeList.Nodes[1].Hashes[int32(sbom.HashAlgorithm_SHA256)] = strings.Repeat("b", 64)
			case "version":
				a.NodeList.Nodes[1].Version = "other"
			case "id":
				a.NodeList.Nodes[1].Identifiers = nil
			}
			if err := validateSRACMerge(f.Document, a); err == nil {
				t.Fatal("silently discarded conflicting inventory identity")
			}
		})
	}
}

func TestSRACRequiresExplicitOptions(t *testing.T) {
	for _, field := range []string{"output", "key", "file", "system", "max-age"} {
		t.Run(field, func(t *testing.T) {
			g, _, _ := sracGenerator(t, "cdx15")
			switch field {
			case "output":
				g.opts.OutputPath = "-"
			case "key":
				g.opts.SRAC.Key = ""
			case "file":
				g.opts.SRAC.File = ""
			case "system":
				g.opts.SRAC.SystemURI = ""
			case "max-age":
				g.opts.SRAC.MaxAge = 0
			}
			if _, err := g.GenerateFromAttestations(nil); err == nil {
				t.Fatal("accepted incomplete SRAC options")
			}
		})
	}
}

func TestSRACMergePreservesBuildRelationships(t *testing.T) {
	base := testsrac.New(time.Now()).Document
	att := testsrac.New(time.Now()).Document
	att.NodeList.Nodes[0].Id = "build-root"
	att.NodeList.RootElements = []string{"build-root"}
	att.NodeList.Nodes[1].Id = "build-package-id"
	att.NodeList.AddEdge(&sbom.Edge{Type: sbom.Edge_contains, From: "build-root", To: []string{"build-package-id"}})
	if err := prepareSRACMerge(base, att); err != nil {
		t.Fatal(err)
	}
	if att.NodeList.Nodes[1].Id != "synthetic-component" || att.NodeList.Edges[0].To[0] != "synthetic-component" {
		t.Fatal("build relationships were not remapped to catalog node")
	}
	g := New(DefaultOptions())
	g.mergePreferAttestation(base, att)
	ids := map[string]bool{}
	for _, n := range base.NodeList.Nodes {
		ids[n.Id] = true
	}
	for _, e := range base.NodeList.Edges {
		if !ids[e.From] {
			t.Fatalf("missing edge source %q", e.From)
		}
		for _, id := range e.To {
			if !ids[id] {
				t.Fatalf("dangling build reference %q", id)
			}
		}
	}
}
