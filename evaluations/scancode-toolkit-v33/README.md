# ScanCode Toolkit v33.0.0 — Evaluation fixture

Status: **evaluation fixture only; upstream bundle redistribution NOT approved**.

Upstream: https://github.com/aboutcode-org/scancode-toolkit
Pinned release: https://github.com/aboutcode-org/scancode-toolkit/releases/tag/v33.0.0 (published 2026-12-01).

This directory contains independently authored synthetic fixtures and a bounded test harness, **not** copies of upstream binaries, source trees, datasets, or packaged dependencies. The fixtures may be redistributed under the repository's public-use rules; the full ScanCode Toolkit bundle requires an exact-artifact third-party licensing and corresponding-source review.

## Running the fixture

Use a disposable, public-only environment; install the exact pinned upstream release into a temporary environment following upstream documentation, then run:

```sh
python evaluations/scancode-toolkit-v33/check_fixture.py --scancode scancode
```

The checker invokes ScanCode on synthetic files and compares JSON license findings. It checks that the scanner detects an Apache-2.0 license in a synthetic file; it is **not** full accuracy or legal qualification. If the scanner cannot run, report BLOCKED, not PASS.

## Qualification gate before distributing a tool bundle

- Inventory exact released artifacts and their SHA-256 digests for Windows and Linux.
- Recover all bundled dependencies and .ABOUT notices, actual SPDX expressions, attribution, and per-component obligation.
- Verify copyleft component source provision and any required offer, licenses, modifications, and CC-BY-4.0 dataset attribution.
- Resolve unknown and incompatible grants; prove both platform runtime paths.
- Approve only an identified immutable distribution payload. A passing fixture does not approve redistribution.

## Public CI safety

Do not install, download, or execute unreviewed third-party software in privileged contexts or with secrets. No workflow is committed here; testing requires separate review of runner costs, permissions, downloads and the proposed CI payload.
