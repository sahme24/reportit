# Reporting a vulnerability

Report security problems privately through GitHub: open the repository's **Security** tab and click **Report a vulnerability**, or go straight to <https://github.com/sahme24/reportit/security/advisories/new>.

Please include:

- what an attacker can do, and to whom,
- the steps or a minimal message that reproduces it,
- the commit or the date you tested the live site.

**Don't** open a public issue or PR with exploit details. **Don't** include real credentials, anyone's personal messages, or a live phishing link: defang links (`hxxps://example[.]com`) and redact personal data.

You'll get a reply within 7 days. Once a fix ships, you're welcome to be credited in the advisory.

[SECURITY.md](../SECURITY.md) describes the trust model and what counts as a vulnerability.

Only test against your own instance or with your own account. Don't run load tests, mass scans or automated scanners against the public site: it runs on a single small VM.
