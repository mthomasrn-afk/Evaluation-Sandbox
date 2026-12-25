# SC-EVAL-01 — Licensing review and redistribution decision

Status: accepted bounded distribution architecture; 2026-12-24.

## Upstream references
- [ScanCode Toolkit v33.0.0 release](https://github.com/aboutcode-org/scancode-toolkit/releases/tag/v33.0.0)
- [Upstream NOTICE](https://github.com/aboutcode-org/scancode-toolkit/blob/develop/NOTICE) (moving branch; consult the exact release notices for version-specific obligations).
- [Upstream project metadata](https://github.com/aboutcode-org/scancode-toolkit/blob/develop/pyproject-scancode-toolkit.toml) (moving branch).

Upstream identifies Apache-2.0 software, CC-BY-4.0 data, and third-party components under additional permissive and copyleft terms. Component-specific .ABOUT records and corresponding-source references must be considered; the top-level license alone is insufficient to authorize redistribution of the complete bundle.

## Historical review findings
The L01 review identified unresolved or conditional obligations involving lxml XSL resources, Windows GCC corresponding source, Linux native component correspondence, unRAR restrictions, Python dependency coverage and reference dataset rights. L01-R1 through R5 stopped at the dataset-rights gate after partial lxml closure. A reference-text copying/disclosure question remained unresolved. This is not a finding of infringement or a determination that upstream distribution is unlawful. Later native/Python redistribution closure was not completed because the distribution architecture changed.

## Accepted decision
Distribute only independently authored adapter infrastructure, acquisition manifests, synthetic fixtures under their documented grants, and approved documentation. Acquire pinned upstream ScanCode v33.0.0 and dependencies directly from upstream; verify digests. Do not mirror upstream archives, wheels, native libraries, reference datasets or corresponding-source bundles. Preserve upstream notices during use. Do not publish private compliance evidence or arbitrary scan results. The adapter is MIT-licensed; see a01-r1/LICENSE and FIXTURE_GRANTS.md. Public availability is not itself a redistribution grant.

## Evidence and review triggers
Authoritative retained campaign records: SC-EVAL-01 L01, L01-R5 consolidated compliance and H4 returns, A01 and A01-R1 qualification returns. This public summary is not a substitute for those records and deliberately excludes restricted source text and private evidence. Reassess before changing pinned versions, mirroring upstream materials, changing the distribution architecture or publishing additional third-party content. This is a bounded engineering compliance determination, not a legal opinion.

[Permanent instrument register](../../instruments/SC-EVAL-01.md)
