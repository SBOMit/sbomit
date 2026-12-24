package generator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/protobom/protobom/pkg/writer"
	"github.com/sbomit/sbomit/pkg/srac"
)

// SRACOptions enables the experimental, strict Safety Context integration.
// Outputs must be new files; the envelope and report are written beside the SBOM.
type SRACOptions struct {
	File      string
	Key       string
	SystemURI string
	MaxAge    time.Duration
}

type bufferCloser struct{ bytes.Buffer }

func (*bufferCloser) Close() error { return nil }

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds input size limit", path)
	}
	return data, nil
}

func (g *Generator) writeSRACOutput(doc *sbom.Document) error {
	opts := g.opts.SRAC
	if g.opts.OutputPath == "" || g.opts.OutputPath == "-" {
		return fmt.Errorf("SRAC requires a file output")
	}
	if opts.File == "" || opts.Key == "" || opts.SystemURI == "" || opts.MaxAge <= 0 {
		return fmt.Errorf("SRAC requires file, trusted key, system URI and positive maximum age")
	}
	artifactPath := g.opts.OutputPath + ".srac.dsse.json"
	reportPath := g.opts.OutputPath + ".srac-report.json"
	for _, path := range []string{g.opts.OutputPath, artifactPath, reportPath} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("SRAC output already exists: %s", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	data, err := readBounded(opts.File, srac.MaxInputBytes)
	if err != nil {
		return err
	}
	key, err := readBounded(opts.Key, 64<<10)
	if err != nil {
		return err
	}
	report, correlationErr := srac.Correlate(data, doc, srac.Policy{KeyPEM: key, SystemURI: opts.SystemURI, MaxAge: opts.MaxAge, Now: time.Now()})
	artifactURI := (&url.URL{Path: filepath.Base(artifactPath)}).String()
	report.Artifact = artifactURI
	var output []byte
	if correlationErr == nil {
		if err := srac.AddReferences(doc, report, artifactURI); err != nil {
			return err
		}
		var buf bufferCloser
		if err := writer.New().WriteStreamWithOptions(doc, &buf, &writer.Options{Format: g.getOutputFormat()}); err != nil {
			return err
		}
		output = buf.Bytes()
		// SPDX 2.3 has no external-reference hash field. Retain the digest in
		// reference comment and report, and use an absolute type
		// URI instead of protobom's generic OTHER token.
		if g.getOutputFormat() == formats.SPDX23JSON {
			output, err = fixSPDXReferences(output, artifactURI, report.AssertionSHA256)
			if err != nil {
				return err
			}
		}
		report.OutputSHA256 = srac.SHA256(output)
	}
	reportData, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	reportData = append(reportData, '\n')
	// A rejected run preserves evidence and diagnostic results, but no SBOM.
	files := []outputFile{{artifactPath, data}, {reportPath, reportData}}
	if correlationErr == nil {
		files = append(files, outputFile{g.opts.OutputPath, output})
	}
	if err := writeNewFiles(files); err != nil {
		return err
	}
	return correlationErr
}

func fixSPDXReferences(data []byte, artifact, digest string) ([]byte, error) {
	var document map[string]interface{}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	packages, _ := document["packages"].([]interface{})
	for _, p := range packages {
		pkg, ok := p.(map[string]interface{})
		if !ok {
			continue
		}
		refs, _ := pkg["externalRefs"].([]interface{})
		for _, r := range refs {
			ref, ok := r.(map[string]interface{})
			if !ok {
				continue
			}
			if ref["referenceLocator"] == artifact && ref["comment"] == "SRAC signed assertion; sha256:"+digest {
				ref["referenceType"] = srac.PredicateType
				// SPDX locator stays a resolvable sibling reference; the SHA-256 in the
				// comment and report binds the original envelope bytes.
			}
		}
	}
	return json.MarshalIndent(document, "", "  ")
}

type outputFile struct {
	path string
	data []byte
}

// Exclusively create every destination before writing any bytes. Existing
// paths, symlinks and hard links are never truncated. Remove only files created
// by this call if publication fails. The SBOM is written last.
func writeNewFiles(files []outputFile) (err error) {
	handles := make([]*os.File, 0, len(files))
	paths := []string{}
	defer func() {
		for _, f := range handles {
			_ = f.Close()
		}
		if err != nil {
			for _, p := range paths {
				_ = os.Remove(p)
			}
		}
	}()
	for _, file := range files {
		f, e := os.OpenFile(file.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if e != nil {
			return e
		}
		handles = append(handles, f)
		paths = append(paths, file.path)
	}
	for i, file := range files {
		if _, err = handles[i].Write(file.data); err != nil {
			return err
		}
		if err = handles[i].Sync(); err != nil {
			return err
		}
	}
	for _, f := range handles {
		if err = f.Close(); err != nil {
			return err
		}
	}
	return nil
}

// SRAC cannot accept a destructive catalog merge that discards conflicting
// qualifiers, versions or artifact hashes before correlation.
func validateSRACMerge(base, att *sbom.Document) error {
	if base == nil || base.NodeList == nil || att == nil || att.NodeList == nil {
		return nil
	}
	index := map[string][]*sbom.Node{}
	for _, b := range base.NodeList.Nodes {
		if b == nil {
			continue
		}
		index["id:"+b.Id] = append(index["id:"+b.Id], b)
		if b.Purl() != "" {
			key := "purl:" + normalizedPURLKey(string(b.Purl()))
			index[key] = append(index[key], b)
		}
	}
	for _, a := range att.NodeList.Nodes {
		if a == nil {
			continue
		}
		candidates := append([]*sbom.Node(nil), index["id:"+a.Id]...)
		if a.Purl() != "" {
			candidates = append(candidates, index["purl:"+normalizedPURLKey(string(a.Purl()))]...)
		}
		for _, b := range candidates {
			if string(b.Purl()) != string(a.Purl()) || (b.Version != "" && a.Version != "" && b.Version != a.Version) {
				return fmt.Errorf("SRAC inventory conflict for %s", b.Purl())
			}
			for algo, value := range b.Hashes {
				if other := a.Hashes[algo]; other != "" && !strings.EqualFold(value, other) {
					return fmt.Errorf("SRAC artifact digest conflict for %s", b.Purl())
				}
			}
		}
	}
	return nil
}

// prepareSRACMerge keeps build relationships pointed at catalog node IDs after
// PURL deduplication. The ordinary merge retains the catalog node's ID.
func prepareSRACMerge(base, att *sbom.Document) error {
	if base == nil || base.NodeList == nil || att == nil || att.NodeList == nil {
		return fmt.Errorf("SRAC merge requires both inventories")
	}
	if err := validateSRACMerge(base, att); err != nil {
		return err
	}
	byPURL := map[string][]string{}
	for _, n := range base.NodeList.Nodes {
		if n != nil && n.Purl() != "" {
			byPURL[string(n.Purl())] = append(byPURL[string(n.Purl())], n.Id)
		}
	}
	remap := map[string]string{}
	for _, n := range att.NodeList.Nodes {
		if n == nil || n.Purl() == "" {
			continue
		}
		matches := byPURL[string(n.Purl())]
		if len(matches) > 1 {
			return fmt.Errorf("SRAC merge is ambiguous for %s", n.Purl())
		}
		if len(matches) == 1 {
			remap[n.Id] = matches[0]
			n.Id = matches[0]
		}
	}
	for _, edge := range att.NodeList.Edges {
		if edge == nil {
			continue
		}
		if id, ok := remap[edge.From]; ok {
			edge.From = id
		}
		for i, to := range edge.To {
			if id, ok := remap[to]; ok {
				edge.To[i] = id
			}
		}
	}
	for i, root := range att.NodeList.RootElements {
		if id, ok := remap[root]; ok {
			att.NodeList.RootElements[i] = id
		}
	}
	return nil
}
