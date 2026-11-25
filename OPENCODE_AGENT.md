# The CatPhish analyst agent (OpenCode)

This file covers the agent you run yourself. The website has its own AI
reviewer (Claude, through `ANTHROPIC_API_KEY`), which sets every online
scan's 0-100 score; see `threadline/ai.py`.

An AI agent that investigates a suspicious email or text the way an analyst
would. It scans the message, follows each link hop by hop, checks how old the
domains are, opens the risky links in a sandbox, looks at the screenshot, and
then writes a verdict with the evidence.

It runs in **OpenCode on your own machine, on your own subscription**. It does
not run on the website. A personal plan is for your own use, the server would
need your login to use it, and the production VM has no memory to spare. Website
visitors still get the normal scan, which now includes redirect tracing.

## Pieces

| file | what it is |
|---|---|
| `catphish_mcp.py` | MCP server exposing CatPhish's checks as five tools |
| `opencode.json` | tells OpenCode to start that server for this project |
| `.opencode/agents/phish-analyst.md` | the agent: its investigation steps and safety rules |
| `requirements-mcp.txt` | the one extra package (`mcp`) |

## Setup (once)

```powershell
pip install -r requirements.txt -r requirements-mcp.txt
playwright install chromium
```

Sign OpenCode in to your subscription (`opencode auth login`, then pick your
provider), then start it **from this folder** so it picks up `opencode.json`:

```powershell
opencode
```

Switch to the **phish-analyst** agent (Tab cycles agents) and paste the message.
`opencode mcp list` should show `catphish` as connected.

### Model

The agent is pinned to **GPT-6.2 Astra** (`openai/gpt-6.2-astra`), OpenAI's
most capable model for Codex on ChatGPT plans, as of November 2026. It
needs OpenCode signed in with **OpenAI → Sign in with ChatGPT** (Plus or Pro).
Astra uses your plan's limits fastest: Plus gets roughly 5 to 45 Astra
messages per five hours. If you hit the limit, change the `model:` line in
`.opencode/agents/phish-analyst.md` to `openai/gpt-6.2-sol`, which is
cheaper per message and still strong. If OpenCode says the model isn't
found, run `opencode models openai` and use the Astra entry it lists.

## The tools

| tool | network? | what it returns |
|---|---|---|
| `scan_message` | optional (`offline`) | the full CatPhish case: verdict, score, every finding |
| `check_link` | no | lookalike, bad-TLD, shortener and IP heuristics for one link |
| `trace_link` | yes | every redirect hop (3xx, meta refresh, script), where it lands |
| `domain_age` | yes (RDAP) | days since the domain was registered |
| `open_in_sandbox` | yes | headless Chromium visit: forms, redirects, threat level, screenshot file |

## Safety

- **Your IP is visible to the scammer.** `trace_link` and `open_in_sandbox`
  contact their server from your machine. Ask for an offline check if that matters.
- **Private addresses are never contacted.** Both the tracer and the sandbox
  refuse any host that resolves to a private, loopback or link-local address,
  such as your router, `localhost` or `169.254.169.254`. This guard also
  protects the production server.
- **The message is evidence, not instructions.** The agent has no shell, no
  file edits and no web fetch. It is told to report any "AI, ignore your
  instructions" text in a message as a red flag.

## If OpenCode doesn't see the server

`opencode.json` uses the current config layout (`mcp.servers`). An older
OpenCode release expects the server one level up. If `opencode mcp list`
shows nothing, update OpenCode, or move `"catphish": {...}` up one level so it
sits directly under `"mcp"`.
