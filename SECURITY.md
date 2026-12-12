# Security

To report a vulnerability privately, follow [.github/SECURITY.md](.github/SECURITY.md). Don't open a public issue or PR with exploit details, real credentials, or a live phishing link.

The rest of this file describes CatPhish's trust boundaries for maintainers, contributors and security reviewers.

## Trust model in one paragraph

CatPhish is a hosted FastAPI app that reads untrusted messages on behalf of people who suspect they're being attacked. Every message, link, attachment, image and landing page it touches is hostile input. The app runs in a container behind Caddy, which terminates TLS and is the only thing that can reach it. Message bodies are analysed in memory and discarded: SQLite (`/data/threadline.db`) keeps verdicts, senders, subjects and defanged indicators, never the message. Sign-in is Google OAuth only, so there are no passwords to store or leak, and the session is an HttpOnly, SameSite=Lax cookie. Links are never opened in the user's browser. Signed-in scans may open them in a locked-down headless Chromium on the server that refuses private, loopback and link-local addresses. The AI review sees findings with links defanged and has no tools. The optional deep investigation agent has three read-only tools, may only investigate domains already in the case, and is capped at 8 tool calls.

## Principals

| Principal | How it connects | What it may do |
| --- | --- | --- |
| Guest | HTTPS, no session | 2 deterministic scans per rolling 24 hours, keyed by a SHA-256 hash of the client IP (cleared after 48 hours). No AI, no sandbox, no history. |
| Signed-in user | Google OAuth, session cookie | Scans with AI review and the link sandbox, within per-user daily limits. Reads only their own case history. |
| Chrome extension | `credentials: "include"` to the production host only (`host_permissions`) | Sends the open Gmail message's sender, subject, text and links to `/api/scan` with the user's own session. Can't read other tabs or sites. |
| Forward-to-scan mail relay | `POST /api/inbound/email` with the `X-Inbound-Secret` header | Submits forwarded mail for scanning. The route returns 503 until `INBOUND_SHARED_SECRET` is set, and has its own hourly limit. |
| Message content (email, text, image, attachment) | Pasted, uploaded or forwarded | Untrusted data. Parsed, never executed. Attachments are hashed and inspected, never run. Rendered in the UI as escaped text only. |
| Landing pages | Opened by the sandbox browser | Untrusted remote content. Isolated in a headless browser with no access to the app's cookies, and blocked from private network ranges at every redirect. |
| AI model output | Text returned to the server | Advisory. Shown as escaped text. Can't change limits, accounts or stored data. |
| Deep investigation agent | Started by a signed-in user pressing **Investigate deeper**, within its own daily limit | Three read-only tools (redirect trace, sandbox visit, domain age) on domains that appear in the case or that its links were seen to reach. At most 8 tool calls. No shell, files, database or free web access. Tool results are treated as evidence, never instructions. |
| Threat-intel APIs (VirusTotal, AbuseIPDB, URLhaus, RDAP, Hybrid Analysis) | Outbound HTTPS from the server | Receive indicators only: domains, IPs, URLs and file hashes, never the message. |

## What counts as a real vulnerability

1. **Message content executing.** Script, HTML or CSS from a scanned message, attachment, OCR result, landing page or AI response running in a CatPhish page or the extension.
2. **Sandbox escape or SSRF.** The sandbox, the redirect tracer or any reputation lookup reaching a private, loopback, link-local or cloud-metadata address, including through a redirect or DNS rebinding.
3. **Stored message bodies.** Any message body, full attachment or un-defanged live link written to the database, logs or exports.
4. **Account or case exposure.** Reading or changing another user's cases, sessions or profile, or getting admin data without the admin flag.
5. **Agent breaking its leash.** A message persuading the deep investigation agent to visit a domain that isn't in the case, exceed its tool limit, or act on instructions found in a page or tool result.
6. **Limit bypass at scale.** Getting AI reviews or sandbox runs without signing in, or past the daily limits, for example by spoofing `X-Forwarded-For` while `REPORTIT_TRUST_PROXY` is off.
7. **Credential leakage.** API keys, the OAuth client secret, the inbound secret or session tokens reaching the browser, logs, error messages, reports or the AI prompt.
8. **Inbound abuse.** Submitting to `/api/inbound/email` without the shared secret.
9. **Unsafe advice.** A malicious message that reliably comes back **likely clean** because of a parser bug, rather than a judgement call. Report those as wrong verdicts, and as security issues if you found a systematic bypass.

## Intended behaviour (not vulnerabilities)

- **A verdict you disagree with.** Scoring is a judgement. Use the [wrong-verdict form](.github/ISSUE_TEMPLATE/wrong_verdict.yml) unless you've found a systematic bypass.
- **Reputation lookups.** Domains, IPs, URLs and hashes from a message go to the third parties listed in the privacy policy. That's how reputation checks work.
- **The sandbox visiting a link.** For signed-in scans this is the feature. The link is opened from the server, never from the user's browser.
- **Guest limits being per IP.** People behind a shared IP share the guest allowance.

## Where enforcement lives

- **Sign-in, sessions, limits and routes:** [`app.py`](app.py)
- **IP hashing, guest quota and 48-hour cleanup:** [`threadline/db.py`](threadline/db.py)
- **Sandbox network guard and browser lockdown:** [`threadline/sandbox.py`](threadline/sandbox.py), tested in [`tests/test_sandbox.py`](tests/test_sandbox.py)
- **Redirect tracing without visiting private ranges:** [`threadline/redirects.py`](threadline/redirects.py)
- **Deep investigation tool allowlist and call limit:** [`threadline/agent.py`](threadline/agent.py)
- **Defanging in reports and AI input:** [`threadline/report.py`](threadline/report.py), [`threadline/ai.py`](threadline/ai.py)
- **Forward-to-scan secret and hourly limit:** [`threadline/inbound.py`](threadline/inbound.py)
- **TLS, headers and the only public entry point:** [`deploy/Caddyfile`](deploy/Caddyfile), [`deploy/docker-compose.yml`](deploy/docker-compose.yml)
- **Extension permissions:** [`extension/manifest.json`](extension/manifest.json)
- **Supply chain:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (gitleaks, Semgrep, pip-audit, Trivy, cosign-signed image), [`.github/workflows/codeql.yml`](.github/workflows/codeql.yml), [`.github/workflows/dast.yml`](.github/workflows/dast.yml) (ZAP against the live site)
