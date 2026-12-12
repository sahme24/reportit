# Contributing to CatPhish

CatPhish is a free, open-source phishing and scam checker. The aim is simple: anyone who gets a suspicious email or text should be able to find out if it's real, and see why, without needing a security team.

There's one maintainer, so small, well-tested PRs get merged fastest.

## What's most useful

1. **Catching more scams.** A new check, or a fix for a scam CatPhish missed. This is the most valuable kind of contribution. Every detection change needs a sanitised sample in `samples/` or a test fixture that triggers it.
2. **Fewer false alarms.** Real messages flagged as scams teach people to ignore the verdict. A fix with a sample of the clean message is just as welcome as a new check.
3. **Bug fixes.** Errors, broken pages, extension problems, parsing edge cases.
4. **Bigger changes.** New pages, new storage, new third-party services or heavy dependencies: open an issue first so we agree on the approach before you spend the time.

If you just want to report a scam CatPhish got wrong, use the [Wrong verdict](.github/ISSUE_TEMPLATE/wrong_verdict.yml) form. That helps too.

## How PRs get merged

Anyone can open an issue or PR. The maintainer ([@sahme24](https://github.com/sahme24)) reviews and merges. A PR can follow every rule here and still be closed if it doesn't fit the project.

To merge, a PR needs:

- the maintainer's approval (see [.github/CODEOWNERS](.github/CODEOWNERS)),
- passing CI: lint, tests, secret scanning, Semgrep, dependency audit and the container scan,
- no new high or critical CodeQL alerts,
- the [PR template](.github/pull_request_template.md) filled in.

PRs are squash-merged, so the PR title becomes the commit on `main`. Merging to `main` deploys to the live site.

## Rules for every PR

### One problem per PR
Fix one thing, including everything that fix needs: engine, app, UI, tests and docs. Unrelated cleanups go in their own PR.

### Never commit anything real or live
- **No real messages with personal data.** Replace names, addresses, phone numbers, account numbers and tracking codes with obvious fakes.
- **No live malicious links.** Defang them (`hxxps://evil[.]example`) or use reserved domains like `example.com`.
- **No real malware.** For attachment checks, use harmless files with the right name or type.
- **No credentials**, even expired ones.

### Keep the guarantees
Read [SECURITY.md](SECURITY.md) before touching scanning code. In short:
- **Message bodies are never stored.** Only the verdict, sender, subject and defanged indicators.
- **Links never open in the user's browser.** Only the server-side sandbox visits them, and it never reaches private addresses.
- **Checks are deterministic and tested.** The AI explains and weighs the evidence; the checks themselves are plain code with unit tests.
- **Lookups fail soft.** A dead third-party API must never break a scan.

### Show that it works
Describe what you ran and what you saw. "Tests pass" alone isn't enough.

```bash
pip install -r requirements-dev.txt
ruff check . && pytest
python -m tools.benchmark CORPUS    # for detection changes: catch rate and false alarms, before and after
```

For UI changes, attach before and after screenshots to the PR on GitHub. Don't commit them.

### Commit titles
Use plain-language conventional commits:
- `feat(urlscan): catch look-alike domains that swap rn for m`
- `fix(sms): stop flagging bank short codes as gateway senders`
- `docs: explain the guest scan limit`

## Reporting

- **Wrong verdicts:** the [Wrong verdict](.github/ISSUE_TEMPLATE/wrong_verdict.yml) form.
- **Bugs:** the [Bug report](.github/ISSUE_TEMPLATE/bug_report.yml) form. Search open issues first.
- **Security problems:** never in a public issue. Follow [.github/SECURITY.md](.github/SECURITY.md).

## Development setup

[docs/self-hosting.md](docs/self-hosting.md) covers running it locally, the optional keys and Docker.
