# CatPhish Chrome extension — Privacy Policy

Last updated: 2026-12-11

CatPhish ("we", "us") makes a Chrome extension that helps you check an email for
phishing signs. This policy describes exactly what the extension does with your
data. It covers the browser extension, not the CatPhish website account beyond
the scan request described below.

## What the extension reads

The extension runs only on `https://mail.google.com/*`. To show the inline scan
button, it reads the message currently open in the Gmail tab:

- the sender name and address,
- the Reply-To address, if present,
- the subject line,
- the first 2,000 characters of visible message body text,
- up to 25 `http`/`https` links in the message.

In the toolbar popup, it reads only the text you paste or type and then submit.

It sends those fields only when you click **Scan with CatPhish** (or the popup's
Scan button). It does not read other tabs, attachments, passwords, or messages
you have not opened, and it does not search your mailbox.

## What it sends

When you click Scan, the extension sends the fields above to the CatPhish scan
API at `POST /api/scan` on `https://catphish.web.app` (or a different API base
you configure yourself for development). The request body is JSON:

```json
{ "raw": "From: ...\nSubject: ...\n\n...body and links...", "kind": "email", "offline": false }
```

If you are signed in to CatPhish in the same browser, the request includes your
CatPhish session cookie so the server can run the signed-in scan and save the
result to your CatPhish history. The extension sends nothing until you click
Scan.

## What it stores

- **In your browser:** your optional API-base preference (`chrome.storage.local`)
  and, for the current browser session only, a cache of recent scan verdicts and
  a short "recent scans" list (`chrome.storage.session`). Session data is cleared
  when the browser closes. There is no analytics, tracking, or advertising code.
- **On the CatPhish server:** anonymous scans are not added to a scan history. If
  you are signed in, the scan is saved to your CatPhish account history so the
  website can show it, as described on the CatPhish website. Anonymous use also
  keeps a short-lived, hashed IP counter for the daily free-scan limit.

## What we do not do

- We do not sell your data.
- We do not use scanned content for advertising.
- We do not use scanned content for any purpose unrelated to checking the
  message and showing you the result.
- We do not read data from sites other than Gmail, and only the message
  currently open in the Gmail tab (plus text you paste into the popup).

## Honesty about results

CatPhish gives a second opinion, not certainty. A **clean** result means no
warning signs were found, not that a message is guaranteed safe. A
**malicious** result means strong evidence was found. Always check the reasons
shown with the verdict.

## Your choices

- Don't click Scan: nothing is sent.
- Switch back to the production API or clear your override:
  `chrome.storage.local.remove("apiBase")`.
- Sign out of CatPhish on the website to stop signed-in scans and history.
- Uninstall the extension to remove its browser storage.

## Children

The extension is not directed to children under 13, and we do not knowingly
collect their data.

## Changes

If this policy changes, we will update the date above and post the new version
at the same URL.

## Contact

Questions or deletion requests: **TODO: replace with a monitored contact
address (for example privacy@your-domain)**.

<!--
Before publishing: replace the TODO contact placeholder with a real, monitored
inbox, host this file at a public URL, and use that URL in the Chrome Web Store
listing. Keep this file in sync with the extension's actual behavior.
-->
