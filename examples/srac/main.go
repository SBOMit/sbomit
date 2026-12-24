// This example creates synthetic fixtures only. It writes no private key.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/writer"
	"github.com/sbomit/sbomit/internal/testsrac"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	dir := filepath.Join("examples", "srac", "generated")
	// Refuse to overwrite an earlier run or a user-supplied directory.
	if err := os.Mkdir(dir, 0755); err != nil {
		return err
	}
	f := testsrac.New(time.Now())
	// Deliberately empty build inventory: the synthetic component comes from
	// the supplied CycloneDX catalog. This is not a live Polarion export.
	for name, data := range map[string][]byte{
		"assertion.dsse.json": f.Envelope(), "trusted.pem": f.Key,
		"witness.json": []byte("{\"predicate\":{\"attestations\":[]}}\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			return err
		}
	}
	if err := writer.New().WriteFileWithOptions(f.Document, filepath.Join(dir, "catalog.cdx.json"), &writer.Options{Format: formats.CDX15JSON}); err != nil {
		return err
	}
	fmt.Println("Synthetic fixtures created in", dir)
	fmt.Println("System URI:", testsrac.System)
	return nil
}
