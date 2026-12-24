# Experimental SRAC correlation and preservation

SBOMit verifies an externally authored Safety Context assertion, correlates its
subjects with the final package inventory, and preserves the original signed
envelope alongside SPDX 2.3 or CycloneDX 1.4/1.5 output. This implements a narrow
experiment for [issue #77](https://github.com/SBOMit/sbomit/issues/77).

The accepted predicate is the **unmerged** upstream
[Safety Context proposal #636](https://github.com/in-toto/attestation/pull/636),
pinned to commit `2adf1e328c2e08918b8587218fb00342ef23c0f4`.
Its schema is embedded locally; see [the upstream notice](../pkg/srac/SCHEMA-NOTICE.md).
Its URI and vocabulary remain experimental. The merged
[in-toto #635](https://github.com/in-toto/attestation/pull/635) clarifies SBOM
predicate versioning; SBOMit adds component correlation and preservation.

## Flow

```mermaid
flowchart TD
    P["Polarion: existing decisions, reviews and evidence"]
    A["Adapter: export context and revision provenance"]
    S["Mapping and signing: upstream Safety Context statement in DSSE"]
    W["Witness build evidence"]
    C["Optional CycloneDX or SPDX catalog"]
    I["SBOMit: resolve inventory, verify signature, schema and policy"]
    M["Correlate exact versioned PURLs and SHA-256 digests"]
    O["Accepted: SBOM references, original envelope and report"]
    R["Rejected: envelope and report, nonzero exit, no SBOM"]
    P --> A --> S --> I
    W --> I
    C --> I
    I --> M
    M -->|Every subject matches| O
    M -->|Invalid, stale, unmatched or ambiguous| R
```

CycloneDX supplies the inventory. Polarion supplies engineering context through
an independently validated adapter and mapping/signing step. A Polarion export
is not automatically a conforming or signed predicate.

## Usage

Supply Witness input, all four SRAC options, and a new output filename:

```sh
sbomit generate witness.json --catalog-file catalog.cdx.json --srac-file assertion.dsse.json --srac-key trusted.pem --srac-system https://example.org/product/revisions/1 --srac-max-age 720h --format cdx15 --output product.cdx.json
```

| Option | Required value |
| --- | --- |
| `--srac-file` | DSSE envelope containing an in-toto Statement v1 |
| `--srac-key` | One trusted Ed25519 PKIX `PUBLIC KEY` PEM block |
| `--srac-system` | Exact authored `predicate.context.system.uri` |
| `--srac-max-age` | Positive Go duration bounding assessment and review age |
| `--output` | New file path; stdout and overwriting existing outputs are rejected |

The catalog remains optional. Packages may come from Witness resolution, a
catalog, or both. In SRAC mode a catalog must have exactly one product root;
the build inventory is attached beneath it. Identifier, version or hash conflicts
that the normal catalog merge would overwrite are rejected.

Successful output consists of three sibling files:

- `product.cdx.json`: SBOM with references on matched components.
- `product.cdx.json.srac.dsse.json`: exact original envelope bytes.
- `product.cdx.json.srac-report.json`: signature result, trusted key ID, system URI,
  evaluation time, maximum age, assessment ID, subjects, matching rules, outcomes,
  and exact envelope/output SHA-256 digests.

Keep these files together: references use an escaped relative URI.
CycloneDX references carry a SHA-256 hash. SPDX 2.3 uses an OTHER reference with
the draft predicate URI as its type and the SHA-256 in its comment; its package
external references have no dedicated hash field.

A correlation rejection exits unsuccessfully and writes only the original
envelope and a report. Outcomes distinguish `matched`, `unmatched`, `ambiguous`,
`invalid` and `stale`. Signature/schema/product/freshness failures are reported
for the assertion before subject matching. No SBOM is emitted if any subject
fails. Configuration, input, inventory-merge, serialization or filesystem errors
may fail before a report can be written.

Outputs are exclusively created, protecting existing files, symlinks and hard
links from truncation. Failed writes remove files created by that call.
Publication is not a transaction across a crash or power loss: consume a bundle
only after a successful command and verify its hashes.

## Verification and matching

1. Verify at least one DSSE signature against the explicitly pinned public key
   using go-securesystemslib. No key discovery or trust-on-first-use occurs.
   Payload type must be `application/vnd.in-toto+json`.
2. Require `https://in-toto.io/Statement/v1` and predicate type
   `https://in-toto.io/attestation/safety-context/v0.1`.
   Validate the embedded draft predicate schema, including URI/date formats.
3. Require the caller's exact system URI and a completed review with reviewer.
   Assessment and review cannot be future-dated; review cannot precede assessment.
   Both must fall within the explicit maximum age at evaluation time.
4. Require at least one subject. Each subject's `name` is a canonical versioned
   PURL; its `digest` contains exactly one lowercase `sha256` value with 64 hex
   characters. Duplicate subjects are rejected.
5. Match full PURLs exactly, preserving case, qualifiers and subpath.
   Require a unique package, consistent version, unique node ID and matching
   artifact SHA-256. Missing digest evidence remains unmatched; a digest conflict
   is invalid. Name-only or fuzzy matching is never used.
6. Add references only if the entire assertion passes. Authored outcome,
   classification, rationale, sources, evidence and review remain unchanged
   inside the preserved signed payload.

Reports are deterministic for the same envelope, inventory, policy and evaluation
time. Newly generated SBOM timestamps/IDs change its output digest. Envelope
inputs are limited to 8 MiB, keys to 64 KiB. Duplicate JSON keys, trailing values
and nesting deeper than 64 are rejected.

## Runnable synthetic example

From the repository root:

```sh
go run ./examples/srac
go run . generate examples/srac/generated/witness.json --catalog-file examples/srac/generated/catalog.cdx.json --srac-file examples/srac/generated/assertion.dsse.json --srac-key examples/srac/generated/trusted.pem --srac-system https://example.invalid/synthetic-product/revision/1 --srac-max-age 24h --format cdx15 --output examples/srac/generated/output.cdx.json
```

The example generates a fresh key in memory and writes only its public key and
signed envelope. Its product and component data are synthetic. Witness inventory
is deliberately empty; the component comes from the example catalog.
This is not live Polarion integration. Existing fixture directories are refused.
Use `spdx23` or `cdx14` and a new output filename for other formats.

For a negative example, use a different `--srac-system` and a new output filename.
The command must fail, report `accepted: false`, and produce no SBOM.

## Boundaries and follow-up work

SBOMit preserves authored safety decisions. It never creates or approves a safety
classification or impact decision. Signature verification establishes authorship
under the caller's pinned key, not engineering correctness, approval authority,
source completeness or compliance.

The system URI is a caller-selected applicability check. Component artifact
digests and output bytes are bound in the report; this does not prove that a
product binary was built for that configuration. The report and generated SBOM
are unsigned. Report hashes do not authenticate an association or output.
Deployments requiring that guarantee must sign the resulting bundle using their
established attestation tooling.

This profile supports one signed assertion with multiple component subjects,
one trusted Ed25519 key and an explicit age policy. It does not implement opaque
sidecar interpretation, automatic Polarion ingestion, keyless/Sigstore
verification, revocation checks, other subject digest algorithms, reference-only
matching, remote evidence verification, change-impact inference or native
functional-safety field mapping. Evidence/source references are schema-validated
and preserved without network retrieval. Unknown predicate extension metadata is
preserved without interpretation as additional validity policy.

Related work: [Polarion exporter](https://github.com/SRAC-Project/srac-polarion),
[Eclipse tracking](https://github.com/eclipse-score/score/issues/3282),
[CycloneDX discussion](https://github.com/CycloneDX/specification/issues/1122).
