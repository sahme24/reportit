# CatPhish Chrome extension

CatPhish reads the email you already have open in Gmail, extracts the sender,
subject, visible body text, and links, and then — when you click Scan — asks the
CatPhish scan API for a verdict with the reasons behind it. It is meant to be a
second opinion, not a guarantee: a **clean** result means nothing suspicious was
found, never that the message is definitely safe.

- Manifest V3, Chrome / Edge (Chromium).
- Works inline in Gmail (a "Scan with CatPhish" button appears under the message
  header) and from the toolbar popup for pasted text or URLs.
- Production API: `https://catphish-22592.northcentralus.cloudapp.azure.com`.

## Develop: load unpacked

1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and select this `extension/` folder.
4. Open any message in Gmail at <https://mail.google.com>. A CatPhish button
   appears under the message header. Click it to scan.

After editing extension files, click the reload icon on the CatPhish card in
`chrome://extensions`, then refresh the Gmail tab. Changes to the content
script only take effect after the Gmail tab is reloaded.

### Point at a local API instead of production

The API base is read from `chrome.storage.local` under the key `apiBase`. The
default is `https://catphish-22592.northcentralus.cloudapp.azure.com`. To use a local server:

1. Start the backend from the repo root (default `http://127.0.0.1:8000`):
   ```bash
   uvicorn app:app --reload
   ```
2. In the extension's DevTools console (the **service worker** link on the
   CatPhish card in `chrome://extensions`, or the popup's own DevTools), run:
   ```js
   chrome.storage.local.set({ apiBase: "http://127.0.0.1:8000" })
   ```
3. For a local development build only, add the loopback origins to
   `host_permissions` in `manifest.json`, then reload the extension:
   ```json
   "host_permissions": [
     "https://mail.google.com/*",
     "https://catphish-22592.northcentralus.cloudapp.azure.com/*",
     "http://127.0.0.1/*",
     "http://localhost/*"
   ]
   ```
   The local backend does not send CORS headers, so the loopback host
   permission is what lets the service worker read its responses. Do **not**
   ship those two entries in the store build: remove them before packaging, and
   run `chrome.storage.local.remove("apiBase")` to switch back to production.
4. Reset to production when done:
   ```js
   chrome.storage.local.remove("apiBase")
   ```

## Permissions explained

| Permission / host | Why it is needed |
| --- | --- |
| `storage` | Saves your optional `apiBase` override and keeps a small session-only cache of recent scan verdicts. Session data is cleared when the browser closes. |
| `https://mail.google.com/*` | Injects the inline scan button and reads the currently open message's sender, subject, visible body snippet, and links so it can scan on request. Nothing is sent until you click Scan. |
| `https://catphish-22592.northcentralus.cloudapp.azure.com/*` | Calls `POST /api/scan`, opens the sign-in/report pages, and sends the session cookie for signed-in scans. |

No `tabs`, `cookies`, `webRequest`, or `<all_urls>` access is requested. The
extension does not read other tabs or messages you have not opened. It only
looks at the message currently visible in the Gmail tab, and it transmits
nothing until you click Scan. It does not run on Outlook; those host entries were
removed because no Outlook code exists.

## What gets sent

When you click **Scan**, the content script sends the open message's `From`,
`Reply-To`, `Subject`, the first 2000 characters of visible body text, and up to
25 `http(s)` links to `POST /api/scan` as:

```json
{ "raw": "...", "kind": "email", "offline": false }
```

The popup sends the text you paste with `kind` inferred as `email` or `sms` based
on whether it starts with known headers. The scan API contract is defined by
`ScanRequest` in the repo's `app.py` (`raw`, `offline`, `kind`, optional
`sender`); this extension does not change it. Nothing is sent until you click
Scan or the popup's Scan button.

## Package for the Chrome Web Store

```bash
./extension/package.sh            # from the repo root
# or
./package.sh                      # from inside extension/
```

This writes `extension/dist/catphish-<version>.zip` containing only runtime
files: `manifest.json`, `background/`, `content/`, `popup/`, and `icons/`.
README, privacy policy, `package.sh`, and `dist/` are excluded. It needs
`python3` (uses `zipfile`, no system `zip` dependency).

## Chrome Web Store submission checklist

- [ ] **Single purpose** (required, one sentence): "Checks the email a user is
      reading in Gmail for phishing signs and explains the result." Do not
      describe unrelated features.
- [ ] **Privacy policy URL**: host `extension/privacy-policy.md` at a public URL
      (for example `https://catphish-22592.northcentralus.cloudapp.azure.com/privacy`) and paste that URL into
      the listing. The policy must be reachable without sign-in.
- [ ] **Screenshots**: at least one 1280×800 or 640×400 PNG/JPEG showing the
      inline Gmail button and a verdict drawer. 1–5 screenshots total; add a
      440×280 small promo tile and a 128×128 store icon if you want featured
      placement.
- [ ] **Data-use disclosures**: declare that the extension handles
      "Authentication information" (session cookie for signed-in scans) and
      "Website content" (the email you explicitly scan). Certify that data is
      not sold, not used for advertising, and not used for purposes unrelated to
      the single purpose. Link the privacy policy.
- [ ] **Permission justifications**: `storage` → API base + session cache;
      `mail.google.com` → read the currently open message so the user can scan
      it; `catphish-22592.northcentralus.cloudapp.azure.com` → call the scan API and open sign-in/report pages.
- [ ] **Remote code**: confirm none. All JavaScript ships in the zip; the
      extension only fetches JSON from `/api/scan`, never scripts or `eval`.
- [ ] **Version bump**: update `version` in `manifest.json` for every upload
      (Chrome rejects reused versions).
- [ ] **Build and smoke test**: run `package.sh`, load the zip/unpacked build in
      a clean Chrome profile, and test (a) a clean Gmail scan, (b) a suspicious
      link, (c) the signed-out sign-in prompt, and (d) the popup paste flow.
- [ ] **No dev leftovers**: default `apiBase` is production, no loopback hosts
      in `host_permissions`, no test keys or personal data in the package.
- [ ] **Honesty check**: listing and screenshots must not promise certainty.
      "Clean" means no warning signs were found; "malicious" means strong
      evidence was found. Always show the reasons.

## Validate locally

```bash
python3 -m json.tool extension/manifest.json > /dev/null
for f in extension/background/service-worker.js extension/content/gmail.js extension/popup/popup.js; do
  node --check "$f"
done
./extension/package.sh
```

## Known gaps

- Icons: `icon-16.png`, `icon-32.png`, `icon-48.png`, and `icon-128.png` all
  exist and are valid PNGs. They are raster exports of the lynx mark rather than
  generated from a checked-in SVG, so regenerating them means replacing the PNGs
  directly.
- Outlook support is not implemented. Its unused host permissions were removed;
  add a content script and review the manifest before re-adding them.
- The inline UI depends on Gmail's current DOM (`data-message-id`, `.a3s`,
  `.gD`, `h2.hP`). Gmail markup changes can break extraction until selectors are
  updated.
- Signed-in scans rely on the CatPhish session cookie; if third-party cookies
  are blocked for the extension origin, the API will fall back to the anonymous
  tier or ask the user to sign in.
