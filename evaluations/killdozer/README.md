# Killdozer track geometry evaluation (public synthetic experiment)
This isolated branch tests the unqualified Phase 3 LDraw candidate. It does not certify functional tracks.

To run, first add **only the public-safe independently-authored** Phase 3 file named
`evaluations/killdozer/phase3.mpd`. It was not transferred by this setup.
The workflow fails closed when the file is absent. See GitHub Actions on this branch.

Checks: LDraw record structure, nominal center-to-center link spacing,
pose matrices, track-submodel count, and sprocket reference count.

**Not checked:** real hinge positions, meshing, volume collisions, stability,
or $250 purchase feasibility. No purchases allowed based on this test.

No external dependencies, paid runners, artifact uploads, secrets or production repo modifications.
