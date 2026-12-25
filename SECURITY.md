# Security policy

This is pre-release software; no supported production release is established. Report vulnerabilities privately through GitHub private vulnerability reporting if enabled. If unavailable, request a private reporting channel without posting exploit details or credentials publicly.

Include affected commit/version, reproduction using synthetic credentials, impact and relevant sanitized logs. Never include real passwords, vaults, session cookies or private keys. Do not test against accounts or systems without authorization.

Security fixes must preserve execution ownership, recovery integrity and credential protection. A passing test suite is necessary but not sufficient for release.

## Reviewed cryptographic call sites

- **Pwned Passwords API lookup** (`password_breach.py`): SHA-1 is the
  specified range-query protocol, not a password storage or authentication
  algorithm. The optional online scan requires consent, sends only the
  first five hexadecimal characters over HTTPS, requests response padding,
  rejects redirects, and compares the remaining characters locally. Prefix
  queries still disclose limited information and timing to the provider.
  See https://haveibeenpwned.com/API/v3#PwnedPasswords.
- **Password reuse detection** (`password_reuse.py`): HMAC-SHA-256 is keyed
  with a fresh 32-byte random secret per scan. It groups equal passwords in
  memory without persisting the key or fingerprints or including them in
  the report. It is not an authentication verifier. This is not a guarantee
  of memory zeroization.
- **Vault key derivation** (`encryption.py`): Argon2id with a random salt
  derives the AES-256-GCM encryption key. Do not replace this KDF with a
  fast digest or reuse either scan mechanism for authentication.

The two CodeQL weak-sensitive-data-hashing findings are reviewed in these
specific contexts. Do not disable the rule globally; revisit the review if
a call site begins storing or transmitting full hashes or reuse fingerprints,
or starts using them for authentication.

## Build dependency review

Pillow was removed from the build requirements after a reported ImageMath
integer-overflow denial-of-service advisory ([GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9)) with no patched version reported at review time.
Native icons are checked-in conversions of the existing trusted project
artwork. Release packaging requires no Pillow import or image conversion.
