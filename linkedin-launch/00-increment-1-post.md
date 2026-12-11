# CatPhish — Increment #1 Build-in-Public Drop

Follows the weekly build-in-public loop: ship something real, share what changed honestly, ask for concrete feedback, and fold real user findings into Increment #2.

> **Opsec rule before posting:** Show *what the scam tried* and *what CatPhish caught* (headers, redirects, disguised attachments, pressure lures). Never share exact regex patterns, scoring weights, or AI prompt internals.

---

## 1. LinkedIn Increment #1 Post (paste as-is — NO link in post body)

I spent months privately building **CatPhish** to help everyday people check suspicious emails and texts before clicking.

Last week I realized I broke the most basic rule of shipping: I was building a "no account needed" phishing checker... and still gating the scanner behind a Google login wall until it "felt ready."

When my own family got hit by convincing delivery and bank scams, nobody wanted to sign up for an account just to double-check a weird text. They just wanted a straight answer in 5 seconds.

So I stopped waiting and just shipped **Increment #1** live:

1. **Zero-login instant scans:** Paste any suspicious email or SMS on `/scan` and run full deterministic checks (SPF/DKIM/DMARC, homoglyph lookalikes, redirect tracing, 10-language lure patterns, and domain age) with no account required.
2. **Static attachment inspection:** Checks disguised extensions, magic-byte mismatches, PDF script/launch triggers, HTML smuggling, Office macros/remote templates, and nested ZIP payloads without executing anything.
3. **Honest edge-case guards:** Anti-bot challenge pages now show up as *unverified* instead of silently passing as clean, and a clean result never means a guarantee — only that no phishing indicators showed up in the signals we checked.
4. **Built-in feedback button:** Hit **"Wrong verdict? Report it"** right on any result.

This is v1 in public — not finished, and I'm deliberately shipping it early so real edge cases shape Increment #2.

**Ask for you:** Drop a sanitized weird scam text/email you received recently (or tell me in the comments where CatPhish misses or misflags something). Next week's update will share the biggest misses and the exact fixes shipped from your feedback.

---

## 2. First Comment (post within 1–2 minutes of publishing)

Try an instant scan here (no account needed): https://catphish.web.app/scan

*(Sign in free with Google only if you want saved case history, AI deep explanations, or sandbox screenshots.)*

If it gets a verdict wrong, hit **"Wrong verdict? Report it"** on the result or drop it here — I'll use your feedback in Increment #2.

---

## 3. 30-Second Short-Form Video Beat Sheet (TikTok / Reels / Shorts)

**Hook / Concept:** *"John didn't know. Now you do."* — relatable package-scam POV + real CatPhish screen recording. Zero real broadcast footage.

| Time | Visual | Spoken / Text Overlay |
|---|---|---|
| **0:00–0:05** | Close-up on phone / staged news-style text card | *"Lost $4,000 tapping one fake delivery link — and the bank said I authorized it."* |
| **0:05–0:11** | Quick POV ordering something online → `"2 days later"` → fake delivery fee SMS pops up | *"I was actually waiting on a package, so my thumb went straight for the link..."* |
| **0:11–0:15** | Thumb hovers 1mm above link → flashback cut (`"I was expecting a package..."`) → pulls back | *"Then I remembered John's story."* |
| **0:15–0:26** | **Real screen recording:** copy SMS → paste into `catphish.web.app/scan` (no login) → instant **MALICIOUS** verdict showing domain age + spoofed URL | *"Paste it into CatPhish — no account needed. Domain registered 2 days ago, lookalike link caught before I tapped."* |
| **0:26–0:32** | Clean dark end-card with monoline lynx mark + `catphish.web.app/scan` | *"John didn't know. Now you do. Link in bio — send me your weirdest scam text and I'll test it next."* |

---

## 4. Metrics to Watch (ignore vanity likes)

- Unique guest scans completed on `/scan`
- Signed-in conversions from guest upgrade prompts
- Verdict feedback submissions (`Looks right` vs. `Wrong verdict`)
- Real user-submitted scam samples for Increment #2
