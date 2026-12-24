# Proposed SRAC correlation and preservation

Status: design proposal for [issue #77](https://github.com/SBOMit/sbomit/issues/77). No runtime support is added by this document.

## Proposal

Add an experimental SBOMit integration that correlates externally authored SRAC safety-context assertions with the component inventory generated from build evidence and/or an existing CycloneDX/SPDX catalog.

Polarion remains the source of engineering decisions. An adapter exports that context; an upstream in-toto predicate provides a carrier. SBOMit's proposed contribution is validating applicability to the resolved inventory, reporting correlation outcomes, and preserving the original signed assertion alongside SBOM output.

This document describes proposed functionality, not an implemented or validated end-to-end integration.

## Proposed flow

```mermaid
flowchart TD
    P["Polarion: engineering decisions, reviews and evidence"]
    A["Polarion adapter: export source context and revision provenance"]
    S["Versioned SRAC assertion: explicit product and component identities"]
    T["Signing step: in-toto statement in a signed envelope"]
    C["Existing CycloneDX or SPDX SBOM: catalog input"]
    W["Witness build evidence"]
    I["SBOMit: resolve inventory, validate applicability and correlate"]
    M{"Unique, valid and current association?"}
    O["SBOM output plus reference to preserved signed assertion"]
    R["Deterministic correlation report: rejected or unresolved associations"]
    P --> A --> S --> T
    C --> I
    W --> I
    T --> I
    I --> M
    M -->|Yes| O
    M -->|No| R
```

CycloneDX and the safety assertion are separate inputs. A Polarion export does not automatically supply component PURLs, artifact digests, a conforming predicate, or a signature. The experiment must make any mapping/signing steps explicit and reject missing identity rather than invent it.

The existing `--catalog-file` path supplies a base catalog alongside Witness evidence. The diagram does not propose an already supported standalone SRAC command.

## Why this remains useful after the in-toto merge

- [in-toto/attestation#635](https://github.com/in-toto/attestation/pull/635) merged documentation clarifications for CycloneDX predicate versioning and SPDX profile validation. It does not implement SBOMit safety-assertion correlation.
- [in-toto/attestation#636](https://github.com/in-toto/attestation/pull/636) proposes a Safety Context predicate and remains open at the time of this update. Reuse and track that work; do not define a competing SBOMit predicate or claim it is an accepted standard.
- SBOMit integration would check whether an externally authored assertion applies to the exact product/component inventory observed in the build, and retain auditable links in generated output.

If an upstream adapter already supplies equivalent validated associations and preserved signed assertions for the final inventory, first demonstrate a remaining build-reconciliation gap before adding another integration.

## Minimal experiment

1. Agree a pinned experimental input schema/profile using the upstream predicate work or an opaque signed companion artifact. Unsupported versions must be reported explicitly.
2. Accept an explicitly supplied assertion alongside existing Witness/catalog inputs. Preserve original bytes and source revision, evidence references, review state and provenance.
3. Use an established verifier with an explicit trusted-signer policy. Parsing an envelope or comparing a digest is not signature/trust verification.
4. Validate schema, product/subject identity, artifact digests where available, and internal references. Identify how each assertion is bound to the product artifact and output inventory; report absent bindings.
5. Match components using a documented rule: exact versioned PURL, document-scoped SBOM reference, or artifact digest. Name-only matching is insufficient; conflicting identifiers must not be silently overridden.
6. Produce a deterministic report with matched, unmatched, ambiguous, invalid and stale outcomes, including the rule and identifiers used.
7. Preserve the signed artifact unchanged and emit a format-supported external reference with its digest where supported. Define how the report binds the exact assertion and output SBOM bytes; do not mutate a signed SBOM or claim a reference alone authenticates an association.

## Acceptance criteria

- Only unique, valid, current associations are emitted as accepted links.
- Invalid, unmatched, ambiguous or stale assertions fail closed for association; an explicitly requested strict experiment returns failure for these outcomes.
- Missing product/component identity, digest conflicts, unsupported versions, untrusted signatures and absent required bindings cannot be reported as verified matches.
- Freshness follows an explicit validity/revision policy. A valid signature alone does not establish freshness, source completeness, engineering correctness or approval validity.
- Original assertion bytes, signer verification result, source revision, evidence and review lifecycle remain auditable.
- Synthetic positive and negative fixtures cover both association results and output-reference preservation.
- No automatic remote retrieval of assertions or evidence is required for the first experiment.
- SBOMit never creates or changes safety classifications, impact decisions or approvals.

## Scope and related work

This proposal covers SBOMit correlation and preservation. Polarion connectivity, authoring safety decisions, creating a new predicate standard, and native functional-safety field mapping are separate work.

- Polarion exporter: https://github.com/SRAC-Project/srac-polarion
- Eclipse tracking issue: https://github.com/eclipse-score/score/issues/3282
- CycloneDX discussion: https://github.com/CycloneDX/specification/issues/1122

Adapter export, predicate conformance, signing, SBOM correlation and downstream interoperability require separate validation. Prototype or proposed SPDX FunctionalSafety mappings must not be presented as released normative support.

## Maintainer decision requested

Would an opaque signed companion artifact be the appropriate first SBOMit experiment while the upstream Safety Context predicate is under review? Agree the input contract, verification boundary and one concrete build-reconciliation use case before runtime implementation.
