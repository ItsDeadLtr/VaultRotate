# Privacy and data handling

The project includes local vault storage, credential import/export, backup and recovery components. Treat vault files, exports, backups and logs as sensitive. Credential exports may contain plaintext secrets. Never commit personal application data.

The source includes a Pwned Passwords range API client that sends the first five hexadecimal characters of a SHA-1 password hash to api.pwnedpasswords.com when invoked. The complete password and hash suffix are not sent by that client. Network providers can observe connection metadata. This does not establish that the client is enabled in every application build.

No comprehensive privacy audit has been completed; this document does not guarantee absence of other network activity in future versions or third-party dependencies.
