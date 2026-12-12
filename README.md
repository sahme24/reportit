<p align="center">
  <a href="https://catphish-22592.northcentralus.cloudapp.azure.com">
    <img src="./extension/icons/icon-128.png" width="80" height="80" alt="CatPhish logo" />
  </a>
</p>

<h1 align="center">CatPhish</h1>

<p align="center">Know if that email or text is real, and see every reason why.</p>

<p align="center">
  <a href="https://catphish-22592.northcentralus.cloudapp.azure.com"><strong>Scan a message</strong></a> ·
  <a href="./extension/README.md">Browser extension</a> ·
  <a href="./docs/README.md">Docs</a> ·
  <a href="./docs/self-hosting.md">Run your own</a> ·
  <a href="./.github/ISSUE_TEMPLATE/wrong_verdict.yml">Report a wrong verdict</a>
</p>

<p align="center">
  <a href="https://github.com/sahme24/reportit/actions/workflows/ci.yml"><img src="https://github.com/sahme24/reportit/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-e8892c" alt="MIT license" /></a>
</p>

<p align="center">
  <img src="./.github/readme/hero.png" width="100%" alt="The CatPhish landing page at night: a cat in a lit apartment window casts a glowing fishing line toward the water, beside the headline 'Know if that text is real.'" />
</p>

Everyone gets phishing emails and scam texts. Companies have a security team to look at them. Everyone else has a spam folder and a gut feeling.

CatPhish reads a suspicious message the way an analyst would. It checks who really sent it, whether the sender's domain vouches for it, where every link actually goes, and what the wording is trying to make you do. Then it gives you one verdict with every reason written out, so you learn the tells instead of just trusting a score.

<p align="center">
  <img src="./.github/readme/case.png" width="100%" alt="A CatPhish case file scoring a fake Office 365 password email 100 out of 100, malicious, with failed SPF, DKIM and DMARC and the pressure phrases highlighted in the message" />
</p>

## What you get

- **Emails, texts and screenshots.** Paste a raw email, paste a text message, or upload a screenshot of one. Screenshots are read with OCR and run through the same checks.
- **Every reason shown.** Each scan becomes a numbered case file with a 0–100 risk score, the findings in plain language, and the suspicious phrases highlighted right in the message.
- **Analyst-grade checks.** Over 40 checks across sender authentication (SPF, DKIM, DMARC), look-alike domains like `0ffice365` and `paypa1`, hidden link tricks, risky attachments, pressure language in 10 languages, and reputation lookups.
- **Links opened safely, never by you.** When you're signed in, CatPhish follows a link in a locked-down browser on the server and shows you a screenshot of where it lands.
- **A second opinion from AI.** Signed-in scans get an AI review that weighs all the evidence and explains the verdict in plain English. The checks gather the facts; the AI never visits anything.
- **What to do next.** Every case ends with concrete steps for that verdict, such as forwarding a scam text to 7726 or where to report a phish.
- **Works where you read mail.** A Chrome extension adds a Scan button to the message you have open in Gmail, and its popup checks pasted text or a link.
- **No account needed to start.** Guests get 2 free scans a day. Sign in with Google for AI analysis, link screenshots and your case history.
- **Private by design.** Message bodies are analysed and then discarded. CatPhish keeps the verdict and the defanged indicators, never the message. See the [privacy policy](https://catphish-22592.northcentralus.cloudapp.azure.com/privacy).

## Try it

Open **[CatPhish](https://catphish-22592.northcentralus.cloudapp.azure.com)**, paste the message, and click **Scan**. To check an email properly, paste its full original source: in Gmail that's **⋮ → Show original**, and in Outlook it's **View → View message source**. The scan page shows you how.

You can also try it on the built-in samples, or from the terminal:

```bash
pip install -r requirements.txt
python -m threadline samples/phish-0ffice365.eml
python -m threadline samples/smish-cra.txt --sms --sender "+1 555 013 4477"
```

## Run it yourself

```bash
git clone https://github.com/sahme24/reportit
cd reportit
pip install -r requirements.txt
cp .env.example .env    # add a Google OAuth client to enable sign-in
uvicorn app:app         # then open http://127.0.0.1:8000
```

Every key is optional except Google sign-in, and lookups fail soft, so a missing or dead API never breaks a scan. [Self-hosting](./docs/self-hosting.md) covers the AI analyst, threat-intel keys, OCR and deploying with Docker.

## Documentation

- **Using it:** [How it works](./docs/how-it-works.md) · [Browser extension](./extension/README.md) · [Privacy policy](https://catphish-22592.northcentralus.cloudapp.azure.com/privacy)
- **Running it:** [Self-hosting](./docs/self-hosting.md) · [VM deploy with Docker and Caddy](./deploy/README.md) · [Forward-to-scan email](./deploy/forward-to-scan.md)
- **Project:** [CONTRIBUTING.md](./CONTRIBUTING.md) · [SECURITY.md](./SECURITY.md) · [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)

## License

MIT. See [LICENSE](./LICENSE). If you run your own instance, use your own API keys and your own Google OAuth client.
