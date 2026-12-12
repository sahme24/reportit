# How CatPhish works

A scan has three stages: gather the evidence, weigh it, and tell you what to do.

## 1. Gather the evidence

The investigation engine lives in the `threadline/` package. Every scan runs these checks:

| Category | What's checked |
| --- | --- |
| Authentication | SPF, DKIM and DMARC results, and the real sender IP recovered from the `Received` chain |
| Spoofing | Reply-To and Return-Path mismatches, display names claiming a brand, company names on free mail accounts |
| Links | Look-alike domains (`0ffice365`, `paypa1`, `rnicrosoft`), punycode, `@` tricks, high-abuse TLDs, shorteners, link text that doesn't match the real address, links to bare IP addresses |
| Attachments | Executable and macro-capable file types, and a SHA-256 hash for every file |
| Wording | Urgency, requests for credentials and claims of authority in 10 languages: English, French, Spanish, Portuguese, Italian, German, Arabic, Russian, Hindi and Chinese. A message in another language is marked as not covered instead of being judged as English |
| Reputation | Domain age through RDAP (no key needed), VirusTotal, AbuseIPDB and URLhaus |
| History | Senders and domains that already showed up in earlier cases |
| Texts (smishing) | Brand lures pointing at unofficial domains, gateway or full-number senders, pressure language, and every link check above |
| Images (OCR) | Links and pressure language hidden in attached or inline images, or in an uploaded screenshot, read with Tesseract and run through the same checks |

For signed-in scans, two more steps run:

- **Link sandbox.** A locked-down headless browser on the server follows the link, records the redirect chain and takes a screenshot of where it lands. It refuses private and internal addresses, so a link can't be used to probe the server's network.
- **AI review.** The AI sees the findings, never the live links (they're defanged), and forms its own verdict on the evidence.

## 2. Weigh it

Each finding adds to a 0–100 risk score, which maps to a verdict: **likely clean**, **suspicious** or **malicious**. On a signed-in scan, the AI's verdict on the evidence becomes the case's single verdict, with a plain-English explanation. The heuristic score is one more piece of evidence it weighs. There is never a second badge that disagrees with the first.

A **likely clean** result means nothing suspicious was found. It never means a message is guaranteed safe.

## 3. Tell you what to do

Every case ends with steps for that verdict: forward a scam text to 7726, report a phish, block the sender, or change a password you may have entered. Cases can be exported as Markdown or JSON.

## Limits

| | Guest | Signed in (Google) |
| --- | --- | --- |
| Scans | 2 a day | Unlimited checks; 3 AI reviews a day |
| Link sandbox screenshots | No | Yes |
| AI review | No | Yes |
| Case history | No | Yes |

Limits use a rolling 24-hour window: each scan frees up exactly 24 hours after it was used.

## What CatPhish keeps

- **Message bodies are analysed, then discarded.** The database keeps the verdict, sender, subject and defanged indicators, never the message itself.
- **Links in your message are never opened in your browser.** Reports defang them (`hxxps://example[.]com`).
- **No passwords.** Sign-in is Google only, so there is no password to leak.
- **Guest limits use a hashed IP**, cleared after 48 hours.

The [privacy policy](https://catphish-22592.northcentralus.cloudapp.azure.com/privacy) lists every third party a scan can reach.

## From the terminal

The engine runs without the web app:

```bash
python -m threadline samples/phish-0ffice365.eml
python -m threadline suspicious.eml --report case.md   # Markdown case file
python -m threadline suspicious.eml --json
python -m threadline samples/smish-cra.txt --sms --sender "+1 555 013 4477"
```

`--offline` skips every network lookup; the header and link checks still run.

## Code map

```
threadline/     the investigation engine
  parser.py     raw email -> headers, auth results, sender IP, bodies, attachments
  auth.py       SPF / DKIM / DMARC and spoofing findings
  urlscan.py    link extraction and look-alike detection
  reputation.py RDAP, VirusTotal, AbuseIPDB, URLhaus
  sms.py        text-message (smishing) analysis
  sandbox.py    the locked-down link browser
  ai.py         the AI review
  scanner.py    orchestration, scoring and the attack chain
  db.py         SQLite: users, sessions, case history
app.py          FastAPI backend: pages and JSON API
static/         the web UI
extension/      the Chrome extension
tools/          benchmark and usage reports
```
