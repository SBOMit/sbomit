package resolve

import (
	"slices"
	"strings"
	"testing"
)

func TestEcosystems(t *testing.T) {
	want := []string{"cargo", "conda", "golang", "maven", "npm", "pypi"}
	if got := Ecosystems(); !slices.Equal(got, want) {
		t.Errorf("Ecosystems() = %v, want %v", got, want)
	}
}

// Every package a sample resolves to must be of an ecosystem Ecosystems
// reports, and carry that ecosystem as its PURL type, so a resolver emitting a
// new PURL type cannot go unlisted.
func TestEcosystemsCoverSamples(t *testing.T) {
	ecos := Ecosystems()
	for _, name := range sampleNames(t) {
		for _, p := range resolveSample(t, name).Packages {
			if !slices.Contains(ecos, p.Ecosystem) {
				t.Errorf("%s: %s has ecosystem %q, not in Ecosystems() %v", name, p.PURL, p.Ecosystem, ecos)
			}
			if !strings.HasPrefix(p.PURL, "pkg:"+p.Ecosystem+"/") {
				t.Errorf("%s: %s does not have PURL type %q", name, p.PURL, p.Ecosystem)
			}
		}
	}
}
