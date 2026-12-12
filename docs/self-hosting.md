# Self-hosting CatPhish

## Run it locally

```bash
git clone https://github.com/sahme24/reportit
cd reportit
pip install -r requirements.txt
cp .env.example .env
uvicorn app:app         # then open http://127.0.0.1:8000
```

Everything in `.env` is optional except Google sign-in. [`.env.example`](../.env.example) documents every setting.

## Google sign-in

Sign-in is Google only, so CatPhish never stores a password.

1. Open [Google Cloud credentials](https://console.cloud.google.com/apis/credentials) and choose **Create credentials → OAuth client ID → Web application**. No billing account is needed.
2. Add these **Authorized redirect URIs**. Google treats `localhost` and `127.0.0.1` as different, so add both, plus your public URL once deployed:
   - `http://127.0.0.1:8000/auth/google/callback`
   - `http://localhost:8000/auth/google/callback`
3. Put the client ID and secret in `.env`:

```
GOOGLE_CLIENT_ID=...apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=...
```

Behind a reverse proxy or a custom domain, also set `OAUTH_REDIRECT_URL`.

## AI analyst

With an [Anthropic API key](https://platform.claude.com) in `.env`, signed-in scans get an AI review that weighs the evidence and sets the verdict. The AI only sees scan results with links defanged; it never visits anything.

```
ANTHROPIC_API_KEY=sk-ant-...
# REPORTIT_AI_MODEL=claude-sonnet-5-5   # default
# REPORTIT_AI_EFFORT=high               # low | medium | high
# REPORTIT_AI_DAILY_LIMIT=3             # AI reviews per user, rolling 24h
# REPORTIT_ANON_DAILY_LIMIT=2           # guest scans per IP, rolling 24h
```

Without a key, scans still run every check; they just skip the AI review.

## Threat-intel keys

Each provider switches on when its key is present, and every lookup fails soft, so a dead API never breaks a scan. RDAP domain-age checks need no key.

```
VT_API_KEY=                # virustotal.com, free tier
ABUSEIPDB_API_KEY=         # abuseipdb.com, free tier
URLHAUS_API_KEY=           # auth.abuse.ch, free
HYBRID_ANALYSIS_API_KEY=   # hybrid-analysis.com, attachment hash lookups
```

## OCR for screenshots and image-only phish

Scammers often put the whole lure in a picture so text filters see nothing. With [Tesseract](https://github.com/tesseract-ocr/tesseract) installed, CatPhish reads attached images and uploaded screenshots and checks the hidden text. The Docker image already includes it.

```bash
sudo apt install tesseract-ocr   # Debian / Ubuntu
brew install tesseract           # macOS
choco install tesseract          # Windows
```

Without Tesseract, scans still work. Cases with images note that the image text wasn't checked.

## Link sandbox

The sandbox opens links in headless Chromium on the server and needs about 1 GB of RAM on its own, so give the host at least 2 GB. The Docker image installs the browser by default. On a small host, build with `--build-arg INSTALL_BROWSER=false` and set `REPORTIT_SANDBOX=off`. Every other check keeps running.

## Docker

```bash
docker build -t catphish .
docker run -p 8080:8080 -v catphish-data:/data --env-file .env catphish
```

Keep `/data` on a volume: it holds the SQLite database, and without the volume a rebuild wipes every account.

For a real deployment with HTTPS, [deploy/README.md](../deploy/README.md) runs the app behind Caddy with Docker Compose. That's how the public instance runs, on an Azure VM. Pushes to `main` deploy automatically through [`.github/workflows/deploy.yml`](../.github/workflows/deploy.yml) once the `VM_HOST` and `VM_SSH_KEY` secrets are set.

## Checks before you push

```bash
pip install -r requirements-dev.txt
ruff check . && pytest
```

CI runs the same checks, plus secret scanning, Semgrep, pip-audit, Trivy and CodeQL. Pushes to `main` also publish a signed container image.
