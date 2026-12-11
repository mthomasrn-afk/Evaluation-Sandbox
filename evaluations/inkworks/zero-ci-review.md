# Inkworks 1.1.0 — zero-CI continuation

2026-12-10 | Upstream 8769b7d4191088a94448294d7bd28ae84d34906c | Independent scoped review, not full qualification.

## Execution boundary

Public upstream source read at the pinned revision using the GitHub connector. Numerical checks executed in an isolated JavaScript environment using independently transcribed expressions from that public source; no upstream module was executed and no private inputs were used. A disposable execution environment's attempt to clone the public upstream failed at DNS resolution. Complete checkout and browser qualification therefore remain blocked in this execution route. No workflow created or dispatched; no CI minutes, caches, artifacts, paid services, private repositories or local user computers used. No permanent upstream vendoring.

## Dependency and implementation findings

- Three.js core reports REVISION 169 (blob f0f4a90230d0fdf77cde7da1a17ca79411bc7b94). OrbitControls imports only the local Three.js module (blob 7360aab9b347eb677b0ea1a18655c5b86626d29d).
- Standard vendor/three/addons/loaders/STLLoader.js and GLTFLoader.js returned 404 at the pinned revision. No native CAD ingestion demonstrated. kit.js accepts geometry via part(geo, mat, ...), uses Mesh and EdgesGeometry, and exposes procedural geometry helpers; this suggests an adapter seam but does not prove import fidelity.
- External Google Fonts requests remain a strict-offline finding. Removing external font references would require testing fallback layout. Browser functionality with egress blocked is unverified.
- new_project.py copies the kit, not the root license explicitly. Confirm generated deliverables retain applicable notices before distribution.
- record.py needs Playwright and FFmpeg and executes a Python clip plan via importlib; only trusted, reviewed plans should be used. Video qualification deferred.
- Upstream CI installs floating Playwright and uploads stills; not used. Full dependency inventory and license closure remain open.

## Independent numerical cross-check

Source formulas and constants inspected in kit/js/mechanisms/starter.js (fdcb49c71cfa71a9a794f52b7572332d3e52a79c), engine.js (f89696ca172e69c538d1fe85ac3391d2adf0e011), pump.js (976ad0ddb03c87476e298bad08e55c0569ba8aa4), and kit/js/sheet.js (3f47bfb77435950c2c5de717777e8bcc14597cf9). Tests independently reproduce the published expressions, not application execution. Absolute tolerance 1e-9 for equality; angles 0–720 inclusive in one-degree increments where applicable.

| ID | Check | Result |
|---|---|---|
| K01 | Starter dead centers 3.2 and 1.6 scene units | PASS |
| K02 | Rod length 2.4 throughout 721 angle samples | PASS; max error 8.88e-16 |
| K03 | Starter 360-degree periodicity | PASS |
| K04 | Monotonic return and outward half cycles | PASS |
| K05 | Engine compression ratio | PASS; 9.999999999999991 |
| K06 | Positive chamber depth at 721 angles | PASS |
| K07 | Engine firing order from offsets and spark phase | PASS; 1-3-4-2 |
| K08 | Exactly one cylinder in power phase across 721 angles | PASS |
| K09 | Pump piston endpoints 0, 1, 0 | PASS |
| K10 | Valve opening later at rising tyre pressure | PASS |
| K11 | Idealized pressure equality at opening | PASS |
| K12 | Downstroke pressure capped at tyre pressure | PASS |

12/12 scoped mathematical checks passed. Pump opening angle at gauge pressures 0.4, 1, 2, 4, 6, 8 and 10 bar respectively: 246.779, 273.440, 294.414, 314.107, 324.800, 332.183, 338.014 degrees. This checks consistency of idealized equations, not physical validation, numerical simulation accuracy, WebGL, controls, or source execution.

## Reproducible numerical check (standalone; no dependencies)

Run the companion kinematics-check.mjs using Node. It is an independently authored synthetic check and does not import upstream code. Results do not constitute runtime acceptance.

## Remaining gates

R01 partial: exact revision and scoped dependencies read, full checkout/inventory blocked.
R02–R07 pending: actual scaffold, browser controls, strict offline operation, relocated output, custom gear illustration, CAD import.
R08 pending: measured comparative authoring efficiency.
R09 partial: license findings recorded, portability and notices unverified.

Recommendation: retain as a promising optional documentation candidate. Next step is complete pinned checkout and browser execution in a disposable environment with approved public-source access and zero CI. No promotion or merge; main remains unchanged.
