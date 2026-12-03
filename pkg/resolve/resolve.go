package resolve

import (
	"path/filepath"
	"slices"
	"sort"

	"github.com/sbomit/sbomit/pkg/attestation"
	"github.com/sbomit/sbomit/pkg/resolver"
	"github.com/sbomit/sbomit/pkg/resolver/network"
)

// Resolve parses a witness attestation bundle (bare in-toto statement or DSSE
// envelope) and derives the packages and files it describes.
func Resolve(data []byte, opts Options) (*Result, error) {
	types := opts.attestationTypes()
	if opts.HashLookup != nil {
		// The installed-package list helps the hash lookup decide versions.
		types = attestation.WithSystemPackages(types)
	}
	attestations, err := attestation.ParseWitnessData(data, types)
	if err != nil {
		return nil, err
	}
	return ResolveAttestations(attestations, opts)
}

// ResolveAttestations derives packages and files from already-parsed
// attestations, avoiding a re-parse when the caller needs the attestations
// for other purposes.
func ResolveAttestations(attestations []attestation.TypedAttestation, opts Options) (*Result, error) {
	if len(attestations) == 0 {
		return &Result{}, nil
	}

	// Extract files from attestations.
	attFiles := attestation.ExtractFilesFromAttestations(attestations, opts.attestationTypes())

	// Convert to resolver.FileInfo, applying user-level exclude globs.
	var files []resolver.FileInfo
	for _, f := range attFiles {
		if shouldExclude(f.Path, opts.ExcludePaths) {
			continue
		}
		files = append(files, resolver.FileInfo{Path: f.Path, Digests: f.Digests})
	}

	// Run through the ecosystem resolver chain (python, go, rust, js, maven).
	resolved := resolver.NewResolverChain().ResolveAll(files)

	// Optionally attribute the remaining system files to OS packages by hash.
	var hashed []hashedPackage
	var warnings []string
	if opts.HashLookup != nil {
		installed := attestation.InstalledPackages(attestations)
		hashed, resolved.Files, warnings = attributeByHash(opts, resolved.Files, installed)
	}

	// Requests the build made. Reported alongside paths; weighing them is the
	// caller's decision.
	downloads := network.NewChain().ResolveAll(network.ExtractConnections(attestations))

	out := assemble(resolved, files, downloads, hashed)
	out.Warnings = warnings
	return out, nil
}

// assemble builds the public Result: one Package per PURL with evidence from
// paths and requests and the files it owns, plus the unclaimed files.
func assemble(resolved resolver.ResolverResult, observed []resolver.FileInfo, downloads []network.Download, hashed []hashedPackage) *Result {
	out := &Result{}

	digestsByPath := make(map[string][]Digest, len(observed))
	for _, f := range observed {
		digestsByPath[f.Path] = f.Digests
	}

	index := make(map[string]int)
	add := func(info resolver.PackageInfo, ev []Evidence) {
		if i, ok := index[info.PURL]; ok {
			out.Packages[i].Evidence = append(out.Packages[i].Evidence, ev...)
			return
		}
		index[info.PURL] = len(out.Packages)
		out.Packages = append(out.Packages, Package{
			Name:      info.Name,
			Version:   info.Version,
			Ecosystem: info.Ecosystem,
			PURL:      info.PURL,
			Evidence:  ev,
		})
	}

	for _, pkg := range resolved.Packages {
		add(pkg, pathEvidence(pkg, digestsByPath))
	}
	for _, d := range downloads {
		add(d.Package, []Evidence{{
			Source:   SourceNetwork,
			PkgMgr:   d.Package.PkgMgr,
			Location: d.URL,
			Artifact: d.Artifact,
			Digests:  copyDigests(d.Digests),
		}})
	}

	for _, hp := range hashed {
		ev := make([]Evidence, 0, len(hp.matches))
		for _, m := range hp.matches {
			ev = append(ev, Evidence{
				Source:   m.source,
				PkgMgr:   hp.info.PkgMgr,
				Location: m.path,
				Digests:  copyDigests(digestsByPath[m.path]),
			})
		}
		add(hp.info, ev)
	}

	for i := range out.Packages {
		pkg := &out.Packages[i]
		sort.SliceStable(pkg.Evidence, func(a, b int) bool {
			ea, eb := pkg.Evidence[a], pkg.Evidence[b]
			if ea.Source != eb.Source {
				return sourceRank[ea.Source] < sourceRank[eb.Source]
			}
			return ea.Location < eb.Location
		})
		pkg.Digests = packageDigest(pkg.Ecosystem, pkg.Evidence)
	}

	// resolved.Owned is sorted by path within each owner.
	for _, owned := range resolved.Owned {
		i := index[owned.OwnerPURL]
		out.Packages[i].Files = append(out.Packages[i].Files,
			File{Path: owned.Path, Digests: copyDigests(owned.Digests)})
	}

	// Hash-matched files belong to their package (matches are path-sorted).
	for _, hp := range hashed {
		i := index[hp.info.PURL]
		for _, m := range hp.matches {
			out.Packages[i].Files = append(out.Packages[i].Files,
				File{Path: m.path, Digests: copyDigests(digestsByPath[m.path])})
		}
	}

	for _, f := range resolved.Files {
		out.Files = append(out.Files, File{Path: f.Path, Digests: copyDigests(f.Digests)})
	}

	// Sorted for reproducible output.
	sort.Slice(out.Packages, func(i, j int) bool { return out.Packages[i].PURL < out.Packages[j].PURL })
	sort.Slice(out.Files, func(i, j int) bool { return out.Files[i].Path < out.Files[j].Path })

	return out
}

// sourceRank orders a package's evidence: paths, then hashes, then requests.
var sourceRank = map[Source]int{SourcePath: 0, SourceHash: 1, SourceNetwork: 2}

// pathEvidence is each cited path, plus the artifact if it is another file.
func pathEvidence(pkg resolver.PackageInfo, digestsByPath map[string][]Digest) []Evidence {
	var artifactPath string
	if pkg.Artifact != nil {
		artifactPath = pkg.Artifact.Path
	}

	var ev []Evidence
	for _, loc := range pkg.Locations {
		digests := digestsByPath[loc]
		if loc == artifactPath {
			// May include a digest read from the path (Gradle's sha1 directory).
			digests = pkg.Artifact.Digests
		}
		ev = append(ev, Evidence{
			Source:   SourcePath,
			PkgMgr:   pkg.PkgMgr,
			Location: loc,
			Artifact: loc == artifactPath,
			Digests:  copyDigests(digests),
		})
	}

	if pkg.Artifact != nil && !slices.Contains(pkg.Locations, artifactPath) {
		ev = append(ev, Evidence{
			Source:   SourcePath,
			PkgMgr:   pkg.PkgMgr,
			Location: artifactPath,
			Artifact: true,
			Digests:  copyDigests(pkg.Artifact.Digests),
		})
	}

	return ev
}

// TODO: comparableDigestEcosystems are those whose registry publishes the artifact's
// sha256. We could add more, but the others are not comparable because they don't publish the artifact's digest, or they publish a different one than the one we compute from the file.
var comparableDigestEcosystems = map[string]struct{}{
	"pypi":  {},
	"cargo": {},
	"conda": {},
}

// packageDigest returns the sha256 all artifact evidence agrees on, or nil if
// there is none, they disagree, or the ecosystem is not comparable.
func packageDigest(ecosystem string, evidence []Evidence) []Digest {
	if _, ok := comparableDigestEcosystems[ecosystem]; !ok {
		return nil
	}

	var value string
	for _, e := range evidence {
		if !e.Artifact {
			continue
		}
		for _, d := range e.Digests {
			if d.Algorithm != "sha256" {
				continue
			}
			if value != "" && value != d.Value {
				return nil
			}
			value = d.Value
		}
	}

	if value == "" {
		return nil
	}
	return []Digest{{Algorithm: "sha256", Value: value}}
}

// copyDigests returns a sorted copy.
func copyDigests(digests []Digest) []Digest {
	if len(digests) == 0 {
		return nil
	}
	out := append([]Digest(nil), digests...)
	attestation.SortDigests(out)
	return out
}

// shouldExclude returns true if the path matches any of the user's exclude globs.
func shouldExclude(path string, patterns []string) bool {
	for _, pattern := range patterns {
		if matched, _ := filepath.Match(pattern, path); matched {
			return true
		}
	}
	return false
}

// Consolidated list of supported PURL types across the path and network resolvers.
// A package of any other ecosystem type should not appear in a Result.
func Ecosystems() []string {
	ecos := append(resolver.NewResolverChain().Ecosystems(), network.NewChain().Ecosystems()...)
	slices.Sort(ecos)
	return slices.Compact(ecos)
}
