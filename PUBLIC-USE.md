# Evaluation Sandbox — public-only use

This repository supports independent, reproducible evaluations of publicly available software with synthetic test inputs. It is not a product distribution repository or a general-purpose compute service.

## Allowed
- Publicly available upstream source and dependencies, retrieved at pinned revisions, subject to applicable licenses.
- Independently authored, explicitly approved nonproprietary test harnesses, synthetic fixtures, and sanitized reproducible evidence.

## Prohibited
- Proprietary or private software, internal tooling, internal documentation, private repository content or dependencies, personal or production data, credentials, and confidential fixtures or results.
- Uploading any material with unclear public disclosure or licensing status. Public availability alone does not establish redistribution permission.
- Paid runners or services, self-hosted runners, and intentional billable storage or compute.

## Execution
- Use a distinct evaluation branch, a bounded workflow, standard free GitHub-hosted runners only, and disposable working directories. Verify repository visibility and runner pricing before execution.
- Retrieve pinned upstream source temporarily; do not permanently vendor it. Review dependency and build scripts. Preserve upstream notices and comply with licenses.
- Treat upstream code as untrusted: no secrets, private-system access, credential persistence, privileged workflow contexts, or unnecessary token permissions. Do not run arbitrary externally supplied workflows. Avoid caches and artifact uploads unless explicitly authorized and verified nonbillable.
- Review the full proposed public payload (including workflow, fixtures, paths, logs and dependencies) for disclosure and licensing before pushing or running. Prefer generic synthetic inputs and bounded sanitized output.
- Use explicit branch/path triggers and job timeouts. Avoid unbounded matrices and automatic retries. Report results with exact tested versions, evidence, and scope; do not equate a smoke test with full qualification.
- Keep main limited to reviewed repository documentation and explicitly approved public-safe infrastructure. Do not merge experimental branches automatically.

These are operating rules, not a technical access-control or billing guarantee. Repository settings and upstream dependencies must be independently checked. Stop if a compliant execution route cannot be established.
