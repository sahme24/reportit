<!--
Read CONTRIBUTING.md first. One problem per PR.
Write the title as a plain-language conventional commit, e.g.
"feat(urlscan): catch look-alike domains that swap rn for m" or
"fix(sms): stop flagging short codes from banks as gateways".
-->

## Problem

<!-- What goes wrong, or what's missing, in a sentence or two. For detection changes, describe the kind of message involved. -->

## Change

<!-- How this PR fixes it, and why each touched area (engine, app, UI, extension) needs to change. -->

## Verification

<!-- The commands you ran and what you saw. "Tests pass" alone isn't enough.
For detection changes, include a sanitised sample that triggers the new check and the benchmark numbers before and after (python -m tools.benchmark CORPUS).
For UI changes, attach before/after screenshots to the PR. Don't commit them. -->

- [ ] No real personal data, credentials or live malicious links in code, samples or tests. Links are defanged.
- [ ] `ruff check .` and `pytest` pass locally.
