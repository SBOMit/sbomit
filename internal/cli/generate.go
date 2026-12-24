package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sbomit/sbomit/internal/generator"
	"github.com/spf13/cobra"
)

var (
	outputPath        string
	outputFormat      string
	documentName      string
	documentVersion   string
	authors           []string
	attestationTypes  []string
	catalog           string
	catalogFile       string
	projectDir        string
	skipPaths         []string
	summaryFlag       bool
	includeOwnedFiles bool
	sracFile          string
	sracKey           string
	sracSystem        string
	sracMaxAge        time.Duration
)

var generateCmd = &cobra.Command{
	Use:   "generate <attestation-file>",
	Short: "Generate an SBOM from witness attestations",
	Long: `Generate a Software Bill of Materials (SBOM) from witness attestation files.

This command parses witness attestations, extracts file information from
material, command-run, and product attestations, resolves files to packages by
ecosystem, and outputs an SBOM in the specified format.

A network-trace attestation, where present, adds the requests the build made.
Every package with a path showing it installed is listed. A package seen only
in a download is listed only where the package manager's install paths could
never have shown it.

By default the SBOM lists packages and only the files no package owns;
--include-owned-files also lists each package's files.

A package checksum is emitted only where it is the sha256 the registry
publishes for the artifact: PyPI, crates.io and conda channels.

Supported output formats:
  - spdx23 (default): SPDX 2.3 JSON format
  - cdx14: CycloneDX 1.4 JSON format
  - cdx15: CycloneDX 1.5 JSON format

Example:
	sbomit generate witness-attestation.json --format spdx23 --output sbom.json`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		attestationFile := args[0]
		if err := runGenerate(attestationFile); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	},
}

func init() {
	generateCmd.Flags().StringVar(&sracFile, "srac-file", "", "Experimental signed Safety Context DSSE envelope")
	generateCmd.Flags().StringVar(&sracKey, "srac-key", "", "Trusted Ed25519 public key in PKIX PEM format")
	generateCmd.Flags().StringVar(&sracSystem, "srac-system", "", "Required exact product configuration URI")
	generateCmd.Flags().DurationVar(&sracMaxAge, "srac-max-age", 0, "Required maximum age of the safety assessment and review (e.g. 720h)")
	rootCmd.AddCommand(generateCmd)

	generateCmd.Flags().StringVarP(&outputPath, "output", "o", "", "Output file path (default: stdout)")
	generateCmd.Flags().StringVarP(&outputFormat, "format", "f", "spdx23", "SBOM output format (supported: spdx23, cdx14, cdx15)")
	generateCmd.Flags().StringVarP(&documentName, "name", "n", "sbomit-sbom", "Name for the SBOM document")
	generateCmd.Flags().StringVarP(&documentVersion, "version", "v", "0.0.1", "Version for the SBOM document")
	generateCmd.Flags().StringSliceVar(&authors, "author", []string{}, "Document authors (can be specified multiple times)")
	generateCmd.Flags().StringSliceVar(&attestationTypes, "types",
		[]string{"material", "command-run", "product", "network-trace"},
		"Attestation types to parse (comma-separated).")
	generateCmd.Flags().StringVarP(&catalog, "catalog", "c", "", "Cataloger to run before processing attestations (supported: syft, trivy)")
	generateCmd.Flags().StringVar(&catalogFile, "catalog-file", "", "Existing SBOM catalog file to merge with attestation-derived packages")
	generateCmd.Flags().StringVar(&projectDir, "project-dir", "", "Project directory to scan with the cataloger (default: current directory)")
	generateCmd.Flags().StringSliceVar(&skipPaths, "skip-path", []string{}, "Exclude paths matching glob pattern")
	generateCmd.Flags().BoolVar(&summaryFlag, "summary", false, "Also print per-package details under each ecosystem (default: only ecosystem counts are shown)")
	generateCmd.Flags().BoolVar(&includeOwnedFiles, "include-owned-files", false, "Also list the files each package owns (default: only files no package owns)")
}

func runGenerate(attestationFile string) error {
	if _, err := os.Stat(attestationFile); os.IsNotExist(err) {
		return fmt.Errorf("attestation file not found: %s", attestationFile)
	}

	validFormats := map[string]bool{
		"spdx23": true, "cdx14": true, "cdx15": true,
		"spdx-2.3": true, "cdx-1.4": true, "cdx-1.5": true,
	}
	if !validFormats[strings.ToLower(outputFormat)] {
		return fmt.Errorf("invalid output format: %s (supported: spdx23, cdx14, cdx15)", outputFormat)
	}

	validCatalogs := map[string]bool{
		"": true, "syft": true, "trivy": true,
	}
	if !validCatalogs[strings.ToLower(catalog)] {
		return fmt.Errorf("invalid catalog: %s (supported: syft, trivy)", catalog)
	}
	if catalog != "" && catalogFile != "" {
		return fmt.Errorf("--catalog and --catalog-file cannot be used together")
	}
	if catalogFile != "" {
		if _, err := os.Stat(catalogFile); os.IsNotExist(err) {
			return fmt.Errorf("catalog file not found: %s", catalogFile)
		}
	}

	opts := &generator.Options{
		DocumentName:      documentName,
		DocumentVersion:   documentVersion,
		Authors:           authors,
		AttestationTypes:  attestationTypes,
		OutputFormat:      outputFormat,
		OutputPath:        outputPath,
		Catalog:           catalog,
		CatalogFile:       catalogFile,
		ProjectDir:        projectDir,
		SkipPaths:         skipPaths,
		IncludeOwnedFiles: includeOwnedFiles,
	}

	if sracFile != "" || sracKey != "" || sracSystem != "" || sracMaxAge != 0 {
		if sracFile == "" || sracKey == "" || sracSystem == "" || sracMaxAge <= 0 || outputPath == "" || outputPath == "-" {
			return fmt.Errorf("SRAC requires --srac-file, --srac-key, --srac-system, positive --srac-max-age and a file --output")
		}
		opts.SRAC = &generator.SRACOptions{File: sracFile, Key: sracKey, SystemURI: sracSystem, MaxAge: sracMaxAge}
	}
	gen := generator.New(opts)
	doc, err := gen.GenerateFromFile(attestationFile)
	if err != nil {
		return fmt.Errorf("failed to generate SBOM: %w", err)
	}

	generator.WriteSummary(os.Stderr, generator.GenerateSummary(doc), summaryFlag)

	if outputPath != "" {
		fmt.Fprintf(os.Stderr, "SBOM written to %s\n", outputPath)
	}

	return nil
}
