package generator

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"

	protospdx "github.com/protobom/protobom/pkg/formats/spdx"
	"github.com/protobom/protobom/pkg/sbom"
	"google.golang.org/protobuf/proto"
)

// An SPDX 2.3 element ID is "SPDXRef-" followed by letters, digits, "." and
// "-". The writer adds the prefix when a node ID lacks it.
const spdxRefPrefix = "SPDXRef-"

var (
	spdxIDBodyRe    = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	spdxIDInvalidRe = regexp.MustCompile(`[^A-Za-z0-9.-]+`)
)

// withSPDXElementIDs returns a copy of doc whose node IDs are valid SPDX
// element IDs, with its edges and root elements rewritten to match.
//
// A package node's ID is its PURL. In SPDX, ":" separates a DocumentRef from
// an element, so "SPDXRef-pkg:npm/react@18.3.1" reads as element
// "npm/react@18.3.1" of an external document "SPDXRef-pkg". The PURL itself
// stays in the package's identifiers, and an ID that is already valid is kept.
//
// IDs are compared as written, with the prefix: "X" and "SPDXRef-X" would be
// the same element, and "SPDXRef-DOCUMENT" is the document's own. Edge ends
// that are not nodes are left as they are.
//
// The document is copied so the one returned to callers, and the CycloneDX
// output, still use the PURL as the ID.
func withSPDXElementIDs(doc *sbom.Document) *sbom.Document {
	out, ok := proto.Clone(doc).(*sbom.Document)
	if !ok || out.GetNodeList() == nil {
		return doc
	}
	nl := out.GetNodeList()

	ids := map[string]string{}
	used := map[string]bool{written(protospdx.DOCUMENT): true}
	for _, n := range nl.GetNodes() {
		id := n.GetId()
		if _, done := ids[id]; done || !validSPDXElementID(id) || used[written(id)] {
			continue
		}
		ids[id] = id
		used[written(id)] = true
	}
	for _, n := range nl.GetNodes() {
		id := n.GetId()
		if _, done := ids[id]; done {
			continue
		}
		renamed := spdxElementID(id, used)
		ids[id] = renamed
		used[written(renamed)] = true
	}

	rename := func(id string) string {
		if renamed, ok := ids[id]; ok {
			return renamed
		}
		return id
	}
	for _, n := range nl.GetNodes() {
		n.Id = rename(n.GetId())
	}
	for _, e := range nl.GetEdges() {
		e.From = rename(e.GetFrom())
		for i, to := range e.GetTo() {
			e.To[i] = rename(to)
		}
	}
	for i, root := range nl.GetRootElements() {
		nl.RootElements[i] = rename(root)
	}

	return out
}

// written is id as the writer emits it.
func written(id string) string {
	return spdxRefPrefix + strings.TrimPrefix(id, spdxRefPrefix)
}

func validSPDXElementID(id string) bool {
	return spdxIDBodyRe.MatchString(strings.TrimPrefix(id, spdxRefPrefix))
}

// spdxElementID makes a valid element ID from id: the invalid characters
// become "-", and a hash of the original keeps IDs that only differed in those
// characters (build=a_b, build=a-b) apart.
func spdxElementID(id string, used map[string]bool) string {
	body := strings.Trim(spdxIDInvalidRe.ReplaceAllString(strings.TrimPrefix(id, spdxRefPrefix), "-"), "-")
	if body == "" {
		body = "Element"
	}

	sum := sha256.Sum256([]byte(id))
	hash := hex.EncodeToString(sum[:])
	var candidate string
	for n := 8; n <= len(hash); n += 8 {
		candidate = body + "-" + hash[:n]
		if !used[written(candidate)] {
			return candidate
		}
	}
	for i := 2; ; i++ {
		if c := candidate + "-" + strconv.Itoa(i); !used[written(c)] {
			return c
		}
	}
}
