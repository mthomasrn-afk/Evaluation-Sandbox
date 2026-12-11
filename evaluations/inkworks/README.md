# Inkworks 1.1.0 — independent evaluation

Status: STARTED — preliminary source review complete; runtime qualification pending.
Date: 2026-12-10

## Source admission

- Upstream: https://github.com/Moh4696/inkworks-skill
- Pinned commit: 8769b7d4191088a94448294d7bd28ae84d34906c (rename/version 1.1.0).
- Retrieve this revision into a disposable directory for testing; do not permanently vendor upstream files or execute its GitHub workflow.
- Public source only. Follow repository PUBLIC-USE.md. No credentials, private inputs, paid runners, caches, artifact uploads or private dependencies.
- Upstream LICENSE (blob bb43009054187c306fc88ead35a7621f08c2fecf): MIT, copyright 2026 exploraX.
- Vendored Three.js LICENSE (blob d33709fbf00f10b928bae20baf72a5c6da92d03a): MIT, copyright 2010–2024 Three.js authors. Preserve both notices; separately inventory remaining dependencies.

## Preliminary static review (independent, no code execution)

| Check | Result | Evidence / qualification |
|---|---|---|
| S01 Pin upstream revision | PASS | Exact commit above |
| S02 Inspect primary and Three.js licenses | PASS (scoped) | Both license files read; not a full dependency audit |
| S03 Inspect local serving design | PASS (static) | skills/inkworks/kit/serve.py binds 127.0.0.1 and sets no-store |
| S04 Inspect runtime imports | PASS (static, scoped) | kit/index.html maps Three.js to local vendor files; js/main.js validates mechanism name and loads relative JS |
| S05 Strict offline readiness | FINDING | kit/index.html references Google Fonts and preconnects to Google domains. Test blocked egress and fallback; remove external references in a separately reviewed derivative if required. |
| S06 Inspect scaffold | FINDING | scripts/new_project.py copies kit, renames mechanism, moves examples; does not explicitly copy root LICENSE into standalone output. Check complete generated notices and remedy if needed before distribution. |
| S07 Inspect existing smoke harness | PASS (availability only) | kit/tools/smoke.py checks play/pause, phase navigation, rate, toggles, chart scrub, callouts and console errors across layouts and sizes. Not executed. |
| S08 Geometry interoperability | OPEN | No CAD import evidenced in reviewed entry point, rendering kit, starter or README. Need synthetic mesh import proof; do not infer full repository absence. |
| S09 Review upstream CI | FINDING | check.yml installs npm YAML and floating Playwright, invokes installer and uploads artifacts. Do not reuse wholesale; pin dependencies and review bounded independent execution. |

Reviewed paths and blobs:
- kit/index.html: 45c5f5d6b86e18f19bb2ea20e933b5a9a7bc473d
- kit/serve.py: 24ffbf6001df99d1edf4a3beda772a1948b23896
- scripts/new_project.py: e1258bcd8554f8968b96e42a876adfd1cdad4041
- kit/js/main.js: 64dbe7d3142a1947a1635c4dee628dd77259dda0
- kit/js/kit.js: 67e6086991b325a6ee87772b01046d87cad77f0a
- kit/js/sheet.js: 3f47bfb77435950c2c5de717777e8bcc14597cf9
- kit/js/mechanisms/starter.js: fdcb49c71cfa71a9a794f52b7572332d3e52a79c
- kit/tools/smoke.py: 5c1113e2300be4dae92dce2dcb2a39630cc70ba6
- .github/workflows/check.yml: da506f73a3b57a050f94528c3a6cb87091bd5186
Paths relative to skills/inkworks except .github and root files.

## Bounded next-stage test matrix

| ID | Test | Acceptance |
|---|---|---|
| R01 | Retrieve exact revision and inventory dependencies and scripts | SHA matches; licenses and versions recorded; review before execution |
| R02 | Scaffold synthetic slider-crank in disposable directory | Expected files, repeatable content, no external writes |
| R03 | Run loopback server, test starter, engine and pump | Both layouts, desktop/mobile, state assertions and no unexplained page errors |
| R04 | Block all non-loopback browser traffic | Functional rendering and interaction; record external attempts; strict offline criterion requires zero external attempts |
| R05 | Test fresh relocated output | No absolute paths, missing dependencies or missing required notices |
| R06 | Author a simple synthetic two-gear illustration | Controls and labels function; independent ratio and direction assertions; distinguish visualization from simulation |
| R07 | CAD interchange probe using synthetic mesh (e.g. glTF/STL) | Record required adapter, units, transforms, mesh fidelity and loss of parametric history; no proprietary design inputs |
| R08 | Compare effort against a plain Three.js baseline | Record code changes, time and agent/inference use where measurable; no invented savings |
| R09 | Review portability and license closure | Standalone output, complete notices, no undisclosed network dependencies |

Execution constraints: preflight repository visibility and pricing before any workflow. Use only standard free public GitHub-hosted runners if needed, a single bounded job with explicit branch/path trigger, minimal read-only permissions, no secret references, no persisted checkout credentials, no caches or artifact uploads, and no automatic retries. Prefer offline/zero-runner static checks first. No workflow created or dispatched in this phase.

Disposition: candidate for interactive technical documentation only. Not qualified as CAD, an engineering solver, or a production dependency. No promotion or merge authorized by this evaluation record. Findings remain open until runtime evidence resolves them.
