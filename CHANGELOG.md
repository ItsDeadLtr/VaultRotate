# Changelog

## Unreleased — 0.1.0-alpha.2

- Replace Security, Rotation, Activity and Settings placeholders with functional desktop pages.
- Stage guided manual replacements securely before external changes and persist user-confirmed rotation history; retain unresolved replacements across restarts.
- Add persistent encrypted idle-lock preferences and backup/export controls.
- Protect pending manual changes against account edits, deletion, conflicting automated tasks and CSV export; verify pending records in encrypted backups.

- Provide a hash-pinned cross-platform source evaluation setup and a disposable test-vault mode that does not open the regular vault.

- Exclude unused GNU Readline from desktop builds and verify it is absent.
- Record package ownership and source versions for collected dependencies, including Debian/Ubuntu native copyright notices where available.
- Remove Pillow from packaging; use checked-in native icons and document reviewed cryptographic call sites.

## 0.1.0-alpha.1 — source-only pre-release

- Add native desktop build candidates for Windows x64, Linux x64 and Apple Silicon macOS, with an isolated frozen-application smoke test and checksum output.
- Identify the upcoming source version as 0.1.0-alpha.1; installers and signing are not yet verified.

- Refresh desktop navigation, vault dialogs, account tables and security dashboards while retaining the original emerald-green dark theme.
- Remove duplicate scan controls and expose the existing vault lock action in the sidebar.
- Credit ChatGPT and Skills Studio on Handshake in the application and README.
- Prepare original desktop application source and tests for public repository migration.
- Document protected rotation, recovery and intervention infrastructure.
- Record outstanding execution-ownership test migration and website adapter implementation.

Historical binary release versions are not asserted to correspond to this source snapshot.
