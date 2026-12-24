# Code signing

SignPath Foundation is a prospective signing provider, not an approved or active integration. Before applying, establish a public source repository, documented build instructions, passing CI, a reviewed Windows packaging recipe and traceability between commits and release artifacts. Verify current eligibility and onboarding requirements with SignPath directly.

Signing must use an approved CI artifact and controlled signing policy. Do not store signing keys in Git. Verify Authenticode signatures and calculate SHA-256 checksums of final signed artifacts before release. Do not describe unsigned artifacts as signed. SBOM and provenance generation must be validated against the actual packaging pipeline.
