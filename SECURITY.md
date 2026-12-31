# Security and privacy

Never add private application source, customer files, drawings, test reports, databases, production credentials, local caches, generated `.knowledge-map` state, user-specific paths, or machine logs to this repository. Use synthetic fixtures only. Do not publish any file merely because it was in another project or passed a keyword scan.

Before each release: review the staged allowlist and full file diff; inspect archive members and metadata; run tests on synthetic projects; scan for secrets and private identifiers; check all dependencies and license provenance; verify Git history is fresh and contains no private commits. Treat map files and model output as untrusted data and verify facts against source. Stop publication on any unresolved finding. Report security issues through a private channel designated by the maintainer after publication; do not post secrets in public issues.
