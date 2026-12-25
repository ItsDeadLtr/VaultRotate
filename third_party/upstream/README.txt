VaultRotate alpha.2 private review inputs

sources.json lists exact upstream locations and SHA-256 digests for the
review cache. It covers multiple platforms, development tools and alternate
runtime versions. Consult bundle-audit.json for the actual frozen inventory.
Qt modules use the qtbase, qtsvg, qtimageformats and where applicable
qtwayland archives. PySide and Shiboken use pyside-setup. The text extracts
include upstream license files, attribution records and referenced notices.
This product includes software developed by the OpenSSL Project for use
in the OpenSSL Toolkit (https://openssl-library.org/). See build-info.json
for separate Python and cryptography runtime versions and the corresponding
OpenSSL LICENSE and AUTHORS files. Ubuntu system packages require the exact
Ubuntu sources listed in the Linux audit, including distribution patches.

Users may replace or modify LGPL libraries and reverse engineer the application
to debug those modifications. See BUILD.md for replacement instructions.
The source list does not establish build correspondence or distribution rights.
No binary distribution until the owner supplies reviewed sources alongside it.

OpenSSL 3.0.16
Copyright (c) 1998-2025 The OpenSSL Project
OpenSSL 3.5.9 and 4.0.3
Copyright (c) 1998-2026 The OpenSSL Project Authors
All three versions
Copyright (c) 1995-1998 Eric A. Young, Tim J. Hudson

Rust archive hashes come from the Cargo.lock files in the cryptography and
pydantic_core source distributions. The parents field identifies each lock.
The Rust notices include optional dependencies and development tools.
