package generator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/protobom/protobom/pkg/sbom"
	"google.golang.org/protobuf/proto"

	"github.com/sbomit/sbomit/pkg/resolve"
)

// SPDX 2.3: "SPDXRef-" followed by letters, digits, "." and "-".
var validSPDXID = regexp.MustCompile(`^SPDXRef-[A-Za-z0-9.-]+$`)

func TestWithSPDXElementIDs(t *testing.T) {
	purl := int32(sbom.SoftwareIdentifierType_PURL)
	pkg := func(id string) *sbom.Node {
		return &sbom.Node{Id: id, Type: sbom.Node_PACKAGE, Identifiers: map[int32]string{purl: id}}
	}
	doc := sbom.NewDocument()
	doc.NodeList.AddRootNode(pkg("pkg:generic/app@1.0.0"))
	for _, n := range []*sbom.Node{
		pkg("pkg:npm/@tanstack/react-query@5.51.1"),
		pkg("pkg:conda/x@1.0?build=a_b"),
		pkg("pkg:conda/x@1.0?build=a-b"),
		pkg("pkg:golang/github.com/!burnt!sushi/toml@v1.3.2"),
		{Id: "File-src-__init__.py", Type: sbom.Node_FILE},
		{Id: "File-src-main.go", Type: sbom.Node_FILE},
	} {
		doc.NodeList.AddNode(n)
	}
	doc.NodeList.AddEdge(&sbom.Edge{Type: sbom.Edge_contains, From: "pkg:generic/app@1.0.0", To: []string{
		"pkg:npm/@tanstack/react-query@5.51.1", "pkg:conda/x@1.0?build=a_b", "pkg:conda/x@1.0?build=a-b",
		"pkg:golang/github.com/!burnt!sushi/toml@v1.3.2", "File-src-main.go",
	}})
	doc.NodeList.AddEdge(&sbom.Edge{Type: sbom.Edge_contains, From: "pkg:conda/x@1.0?build=a_b", To: []string{"File-src-__init__.py"}})

	out := withSPDXElementIDs(doc)

	seen := map[string]bool{}
	for _, n := range out.NodeList.Nodes {
		if !validSPDXID.MatchString(spdxRefPrefix + n.Id) {
			t.Errorf("invalid SPDX element ID %q", n.Id)
		}
		if seen[n.Id] {
			t.Errorf("duplicate SPDX element ID %q", n.Id)
		}
		seen[n.Id] = true
		if n.Type == sbom.Node_PACKAGE && n.Identifiers[purl] == "" {
			t.Errorf("%q lost its PURL", n.Id)
		}
	}
	if len(seen) != len(doc.NodeList.Nodes) {
		t.Errorf("got %d distinct IDs for %d nodes", len(seen), len(doc.NodeList.Nodes))
	}
	if !seen["File-src-main.go"] {
		t.Error("an ID that was already valid should be kept")
	}
	for _, e := range out.NodeList.Edges {
		for _, id := range append([]string{e.From}, e.To...) {
			if !seen[id] {
				t.Errorf("edge refers to %q, which is not a node", id)
			}
		}
	}
	for _, id := range out.NodeList.RootElements {
		if !seen[id] {
			t.Errorf("root element %q is not a node", id)
		}
	}

	// The caller's document is not changed.
	if doc.NodeList.Nodes[1].Id != "pkg:npm/@tanstack/react-query@5.51.1" || doc.NodeList.RootElements[0] != "pkg:generic/app@1.0.0" {
		t.Error("the input document was modified")
	}
}

// writeSample writes the SBOM of a repository sample in format.
func writeSample(t *testing.T, sample, format string) (map[string]any, *resolve.Result) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "test", sample))
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}
	result, err := resolve.Resolve(data, resolve.Options{})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	result = applyRules(result)

	opts := DefaultOptions()
	opts.IncludeOwnedFiles = true
	opts.OutputFormat = format
	opts.OutputPath = filepath.Join(t.TempDir(), "sbom.json")
	g := New(opts)
	if err := g.writeOutput(g.createDocument(result)); err != nil {
		t.Fatalf("write: %v", err)
	}

	raw, err := os.ReadFile(opts.OutputPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("parse output: %v", err)
	}
	return out, result
}

func TestSPDXOutputHasValidElementIDs(t *testing.T) {
	// Conda PURLs carry "?build=", and the paths contain "_".
	out, result := writeSample(t, "python-rioxarray.json", "spdx23")

	ids := map[string]bool{"SPDXRef-DOCUMENT": true}
	purls := map[string]bool{}
	for _, key := range []string{"packages", "files"} {
		elements, _ := out[key].([]any)
		for _, el := range elements {
			m := el.(map[string]any)
			id, _ := m["SPDXID"].(string)
			if !validSPDXID.MatchString(id) {
				t.Errorf("invalid SPDXID %q", id)
			}
			if ids[id] {
				t.Errorf("duplicate SPDXID %q", id)
			}
			ids[id] = true
			refs, _ := m["externalRefs"].([]any)
			for _, r := range refs {
				if loc, _ := r.(map[string]any)["referenceLocator"].(string); loc != "" {
					purls[loc] = true
				}
			}
		}
	}

	rels, _ := out["relationships"].([]any)
	if len(rels) == 0 {
		t.Fatal("expected relationships")
	}
	for _, r := range rels {
		m := r.(map[string]any)
		for _, k := range []string{"spdxElementId", "relatedSpdxElement"} {
			if id, _ := m[k].(string); !ids[id] {
				t.Errorf("relationship %s %q is not an element of the document", k, id)
			}
		}
	}

	for _, p := range result.Packages {
		if !purls[p.PURL] {
			t.Errorf("PURL %s missing from the SPDX output", p.PURL)
		}
	}
}

// CycloneDX allows any bom-ref, and keeps the PURL as it.
func TestCycloneDXOutputKeepsPURLBomRefs(t *testing.T) {
	out, result := writeSample(t, "python-rioxarray.json", "cdx15")

	refs := map[string]bool{}
	components, _ := out["components"].([]any)
	for _, c := range components {
		if ref, _ := c.(map[string]any)["bom-ref"].(string); ref != "" {
			refs[ref] = true
		}
	}
	for _, p := range result.Packages {
		if !refs[p.PURL] {
			t.Errorf("bom-ref %s missing from the CycloneDX output", p.PURL)
		}
	}
}

// IDs must differ as written: the writer adds "SPDXRef-" only when it is
// missing, and "SPDXRef-DOCUMENT" is the document itself.
func TestWithSPDXElementIDsKeepsWrittenIDsUnique(t *testing.T) {
	purl := "pkg:npm/a@1.0.0"
	doc := sbom.NewDocument()
	for _, id := range []string{
		purl,
		spdxElementID(purl, map[string]bool{}), // already valid, and what purl would become
		"X", "SPDXRef-X",
		"DOCUMENT",
	} {
		doc.NodeList.AddNode(&sbom.Node{Id: id, Type: sbom.Node_PACKAGE})
	}

	out := withSPDXElementIDs(doc)

	seen := map[string]bool{spdxRefPrefix + "DOCUMENT": true}
	for _, n := range out.NodeList.Nodes {
		w := written(n.Id)
		if !validSPDXID.MatchString(w) {
			t.Errorf("invalid SPDX element ID %q", w)
		}
		if seen[w] {
			t.Errorf("%q is written twice, or is the document's own ID", w)
		}
		seen[w] = true
	}
	if out.NodeList.Nodes[1].Id != doc.NodeList.Nodes[1].Id || out.NodeList.Nodes[2].Id != "X" {
		t.Error("valid IDs should be kept when they are free")
	}
}

// Only node IDs are renamed. Other edge ends (the document, the empty target
// protobom reads NOASSERTION as, an element of another document) are kept, and
// the caller's document is not changed.
func TestWithSPDXElementIDsRenamesOnlyNodes(t *testing.T) {
	doc := sbom.NewDocument()
	doc.NodeList.AddRootNode(&sbom.Node{Id: "pkg:generic/app@1.0.0", Type: sbom.Node_PACKAGE})
	doc.NodeList.AddNode(&sbom.Node{Id: "pkg:npm/a@1.0.0", Type: sbom.Node_PACKAGE})
	doc.NodeList.AddEdge(&sbom.Edge{Type: sbom.Edge_contains, From: "pkg:generic/app@1.0.0",
		To: []string{"pkg:npm/a@1.0.0", "", "DOCUMENT", "elsewhere"}})
	doc.NodeList.AddEdge(&sbom.Edge{Type: sbom.Edge_dependsOn, From: "DOCUMENT", To: []string{"pkg:npm/a@1.0.0"}})
	before := proto.Clone(doc)

	out := withSPDXElementIDs(doc)

	if !proto.Equal(doc, before) {
		t.Fatal("the input document was modified")
	}
	app, a := out.NodeList.Nodes[0].Id, out.NodeList.Nodes[1].Id
	if got := out.NodeList.Edges[0].To; got[0] != a || got[1] != "" || got[2] != "DOCUMENT" || got[3] != "elsewhere" {
		t.Errorf("edge targets: got %q", got)
	}
	if e := out.NodeList.Edges[0]; e.From != app {
		t.Errorf("edge source: got %q, want %q", e.From, app)
	}
	if e := out.NodeList.Edges[1]; e.From != "DOCUMENT" || e.To[0] != a {
		t.Errorf("edge from the document: got %q -> %q", e.From, e.To)
	}
	if out.NodeList.RootElements[0] != app {
		t.Errorf("root element: got %q, want %q", out.NodeList.RootElements[0], app)
	}
}

func TestWithSPDXElementIDsIsDeterministic(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "test", "python-rioxarray.json"))
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}
	result, err := resolve.Resolve(data, resolve.Options{})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	opts := DefaultOptions()
	opts.IncludeOwnedFiles = true

	ids := func() []string {
		doc := New(opts).createDocument(applyRules(result))
		doc.Metadata = nil // its ID and date are new on every run
		var out []string
		for _, n := range withSPDXElementIDs(doc).NodeList.Nodes {
			out = append(out, n.Id)
		}
		return out
	}
	first := ids()
	for i := 0; i < 5; i++ {
		if got := ids(); !equalStrings(got, first) {
			t.Fatalf("run %d produced different IDs", i+2)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// One document written as SPDX, then CycloneDX, then SPDX again: each output
// is as if written alone, and the document is unchanged.
func TestWriteSPDXAndCycloneDXFromOneDocument(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "test", "python-rioxarray.json"))
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}
	result, err := resolve.Resolve(data, resolve.Options{})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	result = applyRules(result)
	doc := New(DefaultOptions()).createDocument(result)
	before := proto.Clone(doc)

	write := func(format string) map[string]any {
		opts := DefaultOptions()
		opts.OutputFormat = format
		opts.OutputPath = filepath.Join(t.TempDir(), "sbom.json")
		if err := New(opts).writeOutput(doc); err != nil {
			t.Fatalf("write %s: %v", format, err)
		}
		raw, err := os.ReadFile(opts.OutputPath)
		if err != nil {
			t.Fatalf("read %s: %v", format, err)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("parse %s: %v", format, err)
		}
		return out
	}
	spdxIDs := func(out map[string]any) []string {
		var ids []string
		for _, key := range []string{"packages", "files"} {
			elements, _ := out[key].([]any)
			for _, el := range elements {
				ids = append(ids, el.(map[string]any)["SPDXID"].(string))
			}
		}
		return ids
	}

	first := spdxIDs(write("spdx23"))
	cdx := write("cdx15")
	second := spdxIDs(write("spdx23"))

	if !proto.Equal(doc, before) {
		t.Fatal("writing modified the document")
	}
	if !equalStrings(first, second) {
		t.Error("the second SPDX output has different IDs")
	}
	for _, id := range first {
		if !validSPDXID.MatchString(id) {
			t.Errorf("invalid SPDXID %q", id)
		}
	}
	refs := map[string]bool{}
	components, _ := cdx["components"].([]any)
	for _, c := range components {
		if ref, _ := c.(map[string]any)["bom-ref"].(string); ref != "" {
			refs[ref] = true
		}
	}
	for _, p := range result.Packages {
		if !refs[p.PURL] {
			t.Errorf("bom-ref %s missing from the CycloneDX output written after SPDX", p.PURL)
		}
	}
}
