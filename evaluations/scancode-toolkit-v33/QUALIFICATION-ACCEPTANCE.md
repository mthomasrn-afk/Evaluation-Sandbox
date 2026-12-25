# SC-EVAL-01 — Qualification acceptance

**Disposition:** PASS_BOUNDED; owner-approved admission, 2026-12-24. Evaluation Lab instrument, hosted in Evaluation-Sandbox; not a Software Factory dependency.

## Qualified baseline
ScanCode Toolkit v33.0.0, CPython 3.13.11, native Windows AMD64 and Linux x86-64 (Ubuntu 24.04). Upstream acquisition with pinned digests; MIT operational adapter. Qualified branch head: `72ac8ff38bd5863ae0723906e06e5e61fc304a9f`; admission merge: `8cc45da7b68e67e2fd35c6eebba040b6c2e6f5d5`.

## Results
A01-R1 independent consumer: 20/20 on each platform. Baseline regression: 27/29 on each platform; two SBOM export checks excluded. Final fixture identity regression: all 20 identities matched. Normalized semantic results matched across platforms. Accepted scope: trusted file/directory inputs, license and package discovery through the combined profile, native JSON output and repeatability receipts. No inference required after invocation. Individual license/package profiles were not independently replayed.

## Exclusions
SPDX and CycloneDX exports are not qualified and are refused by the operational adapter. Arbitrary archive extraction, native binary metadata parsing, adversarial-input sandboxing and Windows OS-wide network isolation are not qualified. Results require human legal interpretation. Public CI uses synthetic fixtures only. No upstream redistribution is authorized; see [redistribution decision](REDISTRIBUTION-DECISION.md).

## Private evidence anchors (SHA-256)
- SC-EVAL-01_A01-R1_H4_Return.zip: `65e03947dfb36b22a05a84ef2fd89a7e9ea04c8331e20179dc553c221ecf1d90`
- SC-EVAL-01_A01-R1_Qualification_Evidence.zip: `2b49b4074e470d556c29958c9fdfff1653e763d230f96b8a3bd178b31535b85d`
- SC-EVAL-01_A01-R1_Operational_Adapter.zip: `387e423840c8b3858d583938d340ac1fadd32cf83fdfa84f072fb25c94562060`
- SC-EVAL-01_A01-R1_Qualification_Fixtures.zip: `652ea2304fbde01d3c08ebe49a11f7e891b6a3cfae874e4ad146fa2890b85f54`

Detailed baseline and corrective evidence retained privately. Reassess changes to upstream versions, dependency pins, adapter behavior, supported platforms, input boundaries or output formats; perform targeted requalification before expanding accepted scope. This record summarizes existing acceptance, not a new execution.
