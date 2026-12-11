# CatPhish Build-in-Public Launch Pack

Weekly build-in-public cadence modeled on shipping small increments in public and folding user feedback directly into the next release.

> **Unified Brand:** Always use **CatPhish** (`https://catphish.web.app/scan`). The older launch drafts (`01-reveal-post.txt` through `06-checklist.md`) are archived here for reference only — do not publish mixed branding.

## Files

| File | Use it for |
|---|---|
| `00-increment-1-post.md` | **Active:** Increment #1 LinkedIn post, first comment (`catphish.web.app/scan`), 30s POV video beat sheet, and traction metrics |
| `01-reveal-post.txt` | *Archived* long-form reveal draft (CatPhish) |
| `02-scene1-reporter-script.md` | *Archived* reporter read script |
| `03-kling-prompts.md` | *Archived* Kling AI prompts (consumer social testing only) |
| `04-voiceover-scripts.md` | *Archived* trailer VO scripts |
| `05-trailer-timing-sheet.md` | *Archived* 42s trailer edit timeline |
| `06-checklist.md` | *Archived* July big-bang calendar |

## Weekly Build-in-Public Cadence

| Increment | What Ships | What You Post |
|---|---|---|
| **Increment #1 (This Week)** | Zero-login guest scan, static attachment analyzer, bot-challenge guard, inline feedback button, monoline lynx hero | Honest confession post (`00-increment-1-post.md`) + 30s package-scam POV clip; ask people to try breaking it |
| **Increment #2 (Week 2)** | Fixes driven directly by `/api/feedback` + user-submitted scam samples | Opsec-safe teardown of real misses/false positives + *"crediting everyone whose feedback shaped this"* |
| **Increment #3 (Week 3)** | SMS screenshot upload on `/scan`, Chrome extension store packaging, `catphish_mcp.py` walkthrough | Practitioner walkthrough on LinkedIn/GitHub + consumer screenshot demo on Shorts/Reels |
| **Increment #4 (Week 4)** | Forward-to-scan inbound email path + pull checkpoint review | Metrics share + decision on consumer vs. MSP/practitioner wedge |

## Hard Rules (Do Not Break)

- Never include an external link in the LinkedIn post body — drop `https://catphish.web.app/scan` in the first comment within 1–2 minutes.
- Never gate the first scan behind a login. The zero-login guest path stays open; sign-in is only for saved history, AI explanations, and sandbox screenshots.
- Never frame a clean result as a guarantee. Say "no phishing indicators found in the signals we checked."
- Never leak exact detection regexes, scoring weights, or AI prompt templates publicly (Opsec rule).
- Never use real broadcast news footage in any clip.
- Reply to every comment during the first 60–90 minutes and credit contributors whose feedback shipped into the next increment.
