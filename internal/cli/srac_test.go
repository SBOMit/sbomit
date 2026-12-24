package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/writer"
	"github.com/sbomit/sbomit/internal/testsrac"
)

func TestRunGenerateSRAC(t *testing.T) {
	restore := snapshotGenerateGlobals()
	defer restore()
	dir := t.TempDir()
	f := testsrac.New(time.Now())
	sracFile = filepath.Join(dir, "assertion.json")
	sracKey = filepath.Join(dir, "key.pem")
	sracSystem = testsrac.System
	sracMaxAge = 24 * time.Hour
	outputPath = filepath.Join(dir, "out.json")
	outputFormat = "cdx15"
	catalog = ""
	catalogFile = filepath.Join(dir, "catalog.json")
	if err := os.WriteFile(sracFile, f.Envelope(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sracKey, f.Key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writer.New().WriteFileWithOptions(f.Document, catalogFile, &writer.Options{Format: formats.CDX15JSON}); err != nil {
		t.Fatal(err)
	}
	witness := filepath.Join(dir, "witness.json")
	if err := os.WriteFile(witness, []byte("{\"predicate\":{\"attestations\":[]}}"), 0600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := captureGenerateOutput(t, witness)
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "" || !strings.Contains(stderr, "SBOM written to") {
		t.Fatal("unexpected CLI output")
	}
	for _, suffix := range []string{"", ".srac.dsse.json", ".srac-report.json"} {
		if _, err := os.Stat(outputPath + suffix); err != nil {
			t.Fatal(err)
		}
	}
	// Reusing an output is rejected without truncation.
	if err := runGenerate(witness); err == nil {
		t.Fatal("overwrote previous output")
	}
}

func TestRunGenerateSRACRequiresCompleteFlags(t *testing.T) {
	restore := snapshotGenerateGlobals()
	defer restore()
	sracFile = "assertion.json"
	sracKey = ""
	sracSystem = ""
	sracMaxAge = 0
	catalog = ""
	catalogFile = ""
	outputFormat = "spdx23"
	if err := runGenerate(filepath.Join("..", "..", "test", "python-in-toto.json")); err == nil || !strings.Contains(err.Error(), "SRAC requires") {
		t.Fatalf("unexpected error: %v", err)
	}
}
