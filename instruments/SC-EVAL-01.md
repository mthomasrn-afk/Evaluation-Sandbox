# SC-EVAL-01 — ScanCode Toolkit

Status: ADMITTED / PASS_BOUNDED. Owner approved 2026-12-24.

Ownership: Evaluation Lab; interim permanent home: Evaluation-Sandbox. Not a dependency of either Factory.

Version: ScanCode Toolkit 33.0.0; CPython 3.13.11; Windows AMD64 and Linux x86-64.

[Operational adapter and instructions (pinned repository snapshot)](https://github.com/mthomasrn-afk/Evaluation-Sandbox/tree/72ac8ff38bd5863ae0723906e06e5e61fc304a9f/evaluations/scancode-toolkit-v33/a01-r1)

[Official upstream release](https://github.com/aboutcode-org/scancode-toolkit/releases/tag/v33.0.0)

The independently authored MIT adapter acquires and verifies upstream release assets and installs from verified distributed wheels. Do not mirror or redistribute upstream binaries, dependencies, or reference datasets. Public CI is restricted to synthetic fixtures under PUBLIC-USE.md. Ordinary private evaluation uses the documented local interface; never upload arbitrary targets or findings to public CI.

Qualified scope: combined-profile license and copyright detection, package identification, declared dependency extraction, machine-readable JSON, semantic repeatability and target preservation. Independent consumer qualification: 20/20 checks per native platform, as recorded in accepted A01-R1 returns.

Excluded: SPDX and CycloneDX export; arbitrary archive extraction; native binary metadata parsing. Individual profiles not independently replayed. Windows OS-wide network isolation unproven. Not an adversarial security sandbox. Findings are not legal adjudications.

Qualification evidence: SC-EVAL-01 A01 and A01-R1 accepted return packages; retain separately, do not publish private redistribution review evidence. No further functional qualification required within this scope. Version or substantive adapter changes require impact review.
