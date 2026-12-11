"""Sandbox batching: link ordering, skipped results, and the total time budget.

The budget tests use real asyncio sleeps rather than mocks, so they prove the
cancellation actually happens and not just that a function was called.
"""

import asyncio
import time

from threadline.models import BAD, INFO, OK, WARN, ChainNode, UrlInfo
from threadline import ai
from threadline.sandbox import (_bounded, acquire_within, chain_after_detonation,
                                detect_bot_challenge, prioritize,
                                run_with_budget, sandbox_finding, skipped_result)


def make_url(name, flags):
    return UrlInfo(url="https://" + name + "/", domain=name, defanged="hxxps://" + name + "/",
                   flags=flags)


def make_sleeper(seconds, value):
    async def job():
        await asyncio.sleep(seconds)
        return value
    return job


def make_failer():
    async def job():
        raise RuntimeError("this link blew up")
    return job


def make_tracker(seconds, running, peak):
    # Records how many jobs are running at the same moment, so a test can see
    # the concurrency limit being enforced rather than assuming it is.
    async def job():
        running.append(1)
        if len(running) > peak[0]:
            peak[0] = len(running)
        await asyncio.sleep(seconds)
        running.pop()
        return "done"
    return job


def make_cleaner(closed_log):
    # Stands in for a browser page: the real one closes its context in a
    # finally block, and the shared browser must not be shut down before that
    # has happened.
    async def job():
        try:
            await asyncio.sleep(5)
        finally:
            closed_log.append("closed")
    return job


def test_flagged_links_are_opened_before_clean_ones():
    # Only a few links get opened. If they went in email order, a phishing
    # link sitting behind five harmless footer links would never be looked at,
    # and an attacker who knew that could simply pad the message.
    urls = [make_url("logo.example", []), make_url("social.example", []),
            make_url("evil-login.example", ["high-abuse TLD .top"]),
            make_url("unsubscribe.example", [])]
    ordered = prioritize(urls)
    assert ordered[0].domain == "evil-login.example"


def test_prioritize_keeps_the_original_order_within_each_group():
    # The reorder is meant to be predictable. Shuffling links of equal weight
    # would make the same email open different links on different runs.
    urls = [make_url("a.example", []), make_url("b.example", ["flag"]),
            make_url("c.example", []), make_url("d.example", ["flag"])]
    ordered = prioritize(urls)
    names = []
    for url_info in ordered:
        names.append(url_info.domain)
    assert names == ["b.example", "d.example", "a.example", "c.example"]


def test_prioritize_leaves_an_all_clean_list_alone():
    # Most newsletters have no flagged links at all. Their order must come
    # back exactly as given, not scrambled by a sort that treats them as ties.
    urls = [make_url("x.example", []), make_url("y.example", []), make_url("z.example", [])]
    ordered = prioritize(urls)
    assert ordered[0].domain == "x.example"
    assert ordered[2].domain == "z.example"


def test_prioritize_does_not_change_the_list_it_was_given():
    # The case still holds its links in the order they were found. Reordering
    # that list in place would quietly change what the results page shows.
    urls = [make_url("a.example", []), make_url("b.example", ["flag"])]
    prioritize(urls)
    assert urls[0].domain == "a.example"


def test_prioritize_rejects_a_non_list():
    # A tuple or None here would loop happily and return something wrong
    # far from the cause; failing at the door names the real mistake.
    raised = False
    try:
        prioritize(None)
    except ValueError:
        raised = True
    assert raised


def test_skipped_result_says_the_link_was_not_opened():
    # A link that ran out of time must not look like a link that was checked
    # and found clean. The result has to carry a clear "skipped" marker.
    result = skipped_result("https://a.example/", "a.example")
    assert result["error"] == "skipped"
    assert result["landed_on"] == "a.example"
    assert result["screenshot"] is None


def test_skipped_result_never_raises_a_finding():
    # The result goes through the same scoring path as a real one. If a link
    # that was never opened produced a warning, an empty result would be
    # reported as a threat.
    result = skipped_result("https://a.example/", "a.example")
    assert sandbox_finding(result, "hxxps://a.example/") is None


def test_skipped_result_rejects_non_text():
    # url and domain are written straight into the case. A wrong type would
    # be stored and only blow up later when the report is rendered.
    raised = False
    try:
        skipped_result(None, "a.example")
    except ValueError:
        raised = True
    assert raised


def test_budget_lets_fast_jobs_finish_and_returns_their_indexes():
    # The ordinary case: when everything finishes inside the budget nothing
    # should be skipped, and every job should be reported as finished.
    jobs = [make_sleeper(0.01, "a"), make_sleeper(0.02, "b"), make_sleeper(0.03, "c")]
    finished, skipped, aborted = asyncio.run(run_with_budget(jobs, 2, 5))
    assert sorted(finished) == [0, 1, 2]
    assert skipped == []
    assert aborted is False


def test_budget_cancels_a_slow_job_instead_of_waiting_for_it():
    # This is the bug that made scans run for a minute: the batch waited for
    # every link. A job that would take 5s must be cut off at the budget and
    # reported as skipped, while the fast one still counts.
    jobs = [make_sleeper(0.01, "fast"), make_sleeper(5, "slow")]
    started = time.time()
    finished, skipped, aborted = asyncio.run(run_with_budget(jobs, 2, 0.4))
    elapsed = time.time() - started
    assert finished == [0]
    assert skipped == [1]
    assert elapsed < 2.0


def test_budget_bounds_the_whole_batch_not_each_job():
    # Six slow jobs two at a time would take 9s if each were allowed its full
    # time. The budget is on the total, so the batch must stop near 0.4s no
    # matter how many jobs are queued behind.
    jobs = []
    for number in range(6):
        jobs.append(make_sleeper(3, number))
    started = time.time()
    finished, skipped, aborted = asyncio.run(run_with_budget(jobs, 2, 0.4))
    elapsed = time.time() - started
    assert finished == []
    assert len(skipped) == 6
    assert elapsed < 2.0


def test_budget_reports_never_started_jobs_as_skipped():
    # With one slot and a slow first job, the rest never even start. They
    # still have to appear as skipped, or they would vanish from the results
    # as though the link had never been in the email.
    jobs = [make_sleeper(5, "a"), make_sleeper(5, "b"), make_sleeper(5, "c")]
    finished, skipped, aborted = asyncio.run(run_with_budget(jobs, 1, 0.3))
    assert finished == []
    assert skipped == [0, 1, 2]


def test_budget_respects_the_concurrency_limit():
    # Three browser pages at once pushed the production box into swapping and
    # made a scan three times slower, so the limit has to actually hold.
    running = []
    peak = [0]
    jobs = []
    for number in range(6):
        jobs.append(make_tracker(0.05, running, peak))
    asyncio.run(run_with_budget(jobs, 2, 5))
    assert peak[0] == 2


def test_budget_runs_cleanup_in_cancelled_jobs():
    # Each real job closes its browser context in a finally block. If a
    # cancelled job skipped that, the contexts would leak and the shared
    # browser would be shut down underneath them.
    closed = []
    jobs = [make_cleaner(closed), make_cleaner(closed)]
    asyncio.run(run_with_budget(jobs, 2, 0.3))
    assert closed == ["closed", "closed"]


def test_budget_survives_a_job_that_raises():
    # One link crashing the page must not take the whole scan down or hide
    # the links that did work. The failed one is simply in neither list.
    jobs = [make_failer(), make_sleeper(0.01, "ok")]
    finished, skipped, aborted = asyncio.run(run_with_budget(jobs, 2, 5))
    assert finished == [1]
    assert skipped == []


def test_budget_stops_everything_when_the_callback_says_stop():
    # The streaming endpoint returns False when the phone has gone away.
    # Carrying on opening links for someone who has left wastes the only CPU
    # the server has, so the remaining jobs must be cancelled.
    async def stop_after_first(index, value):
        return False

    jobs = [make_sleeper(0.01, "first"), make_sleeper(5, "b"), make_sleeper(5, "c")]
    started = time.time()
    finished, skipped, aborted = asyncio.run(
        run_with_budget(jobs, 3, 5, stop_after_first))
    elapsed = time.time() - started
    assert aborted is True
    assert finished == [0]
    assert skipped == [1, 2]
    assert elapsed < 2.0


def test_budget_callback_sees_each_result_as_it_finishes():
    # The scanner streams each link to the phone the moment it completes, so
    # the callback has to receive the job's own return value, not a batch at
    # the end.
    seen = []

    async def record(index, value):
        seen.append(value)
        return True

    jobs = [make_sleeper(0.01, "x"), make_sleeper(0.02, "y")]
    asyncio.run(run_with_budget(jobs, 2, 5, record))
    assert sorted(seen) == ["x", "y"]


def test_budget_with_no_jobs_returns_empty_results():
    # An email with no links reaches this with an empty list. It must hand
    # back empty results rather than raising or waiting out the budget.
    started = time.time()
    finished, skipped, aborted = asyncio.run(run_with_budget([], 2, 5))
    assert finished == []
    assert skipped == []
    assert aborted is False
    assert time.time() - started < 1.0


def test_budget_rejects_bad_settings():
    # These come from environment variables. A zero or negative value would
    # either cancel everything instantly or never time out, and a typo should
    # fail loudly at the call, not turn into a mysterious empty scan.
    bad_calls = [
        ([], 0, 5),
        ([], 2, 0),
        ([], 2, -1),
        ([], True, 5),
        ([], 2, "20"),
        (None, 2, 5),
    ]
    for jobs, concurrency, budget in bad_calls:
        raised = False
        try:
            asyncio.run(run_with_budget(jobs, concurrency, budget))
        except ValueError:
            raised = True
        assert raised, "accepted " + repr((jobs, concurrency, budget))


def test_skipped_result_can_say_the_browser_was_unavailable():
    # "Ran out of time" and "the browser could not start" are different
    # problems. Reporting both as a time limit would send someone looking
    # for a slow link when the real fault is the server.
    result = skipped_result("https://a.example/", "a.example", "unavailable")
    assert result["error"] == "unavailable"


def test_skipped_result_rejects_an_unknown_reason():
    # The reason ends up in the page text. A typo that slipped through would
    # show a blank or misleading explanation, so only the two real reasons
    # are accepted.
    raised = False
    try:
        skipped_result("https://a.example/", "a.example", "gremlins")
    except ValueError:
        raised = True
    assert raised


def test_bounded_returns_the_result_when_the_step_finishes_in_time():
    # Cleanup steps are wrapped in this. When they work normally their
    # result must come straight through untouched.
    value = asyncio.run(_bounded(make_sleeper(0.01, "closed")(), 5, "test step"))
    assert value == "closed"


def test_bounded_gives_up_on_a_step_that_never_finishes():
    # This is the guard against the hang seen in production: closing a page
    # that has stopped responding waits forever. The step has to be abandoned
    # after its deadline so the scan can carry on and return a result.
    started = time.time()
    value = asyncio.run(_bounded(make_sleeper(30, "never")(), 0.3, "stuck step"))
    assert value is None
    assert time.time() - started < 3.0


def test_bounded_swallows_a_failing_step():
    # A cleanup call that raises (browser already gone, driver crashed) must
    # not turn a finished scan into an error. It is logged and walked past.
    value = asyncio.run(_bounded(make_failer()(), 5, "failing step"))
    assert value is None


def test_acquire_within_takes_a_free_slot():
    # The ordinary case: nobody else is scanning, so the slot is available
    # immediately and the scan must not be delayed at all.
    async def run():
        gate = asyncio.Semaphore(1)
        got = await acquire_within(gate, 1)
        return got
    assert asyncio.run(run()) is True


def test_acquire_within_gives_up_when_the_slot_stays_taken():
    # If another scan is holding the browser for too long, waiting forever
    # would freeze this one. After the wait it has to report failure so the
    # links can be marked "not opened" and the scan can finish.
    async def run():
        gate = asyncio.Semaphore(1)
        await gate.acquire()
        started = time.time()
        got = await acquire_within(gate, 0.3)
        return got, time.time() - started
    got, elapsed = asyncio.run(run())
    assert got is False
    assert elapsed < 2.0


def test_acquire_within_gets_the_slot_when_it_frees_up_in_time():
    # A short queue is the normal busy case: one scan finishes while another
    # waits. The waiting scan must take the slot, not give up early.
    async def run():
        gate = asyncio.Semaphore(1)
        await gate.acquire()

        async def free_it_soon():
            await asyncio.sleep(0.1)
            gate.release()

        asyncio.ensure_future(free_it_soon())
        return await acquire_within(gate, 2)
    assert asyncio.run(run()) is True


def test_the_gate_makes_two_batches_take_turns():
    # One scan's Chromium already fills the production VM. Two scans at the
    # same moment must therefore never have their browsers open together, so
    # at no point may more than one batch be inside the gate.
    inside = []
    peak = [0]

    async def batch(gate):
        got = await acquire_within(gate, 5)
        assert got is True
        inside.append(1)
        if len(inside) > peak[0]:
            peak[0] = len(inside)
        await asyncio.sleep(0.1)
        inside.pop()
        gate.release()

    async def run():
        gate = asyncio.Semaphore(1)
        await asyncio.gather(batch(gate), batch(gate), batch(gate))

    asyncio.run(run())
    assert peak[0] == 1


def test_acquire_within_rejects_bad_arguments():
    # These come straight from configuration. A negative wait or the wrong
    # object should fail loudly at the call rather than hang or crash later.
    async def run(gate, seconds):
        return await acquire_within(gate, seconds)

    bad_calls = [(None, 1), ("gate", 1), (asyncio.Semaphore(1), -1),
                 (asyncio.Semaphore(1), "5")]
    for gate, seconds in bad_calls:
        raised = False
        try:
            asyncio.run(run(gate, seconds))
        except ValueError:
            raised = True
        assert raised, "accepted " + repr((gate, seconds))


def test_the_ai_call_has_a_bounded_timeout():
    # The SDK's own default is ten minutes with retries, so a single slow
    # response could keep a scan on screen for half an hour. The limit has to
    # stay short enough that the heuristic verdict is returned instead.
    assert 0 < ai.API_TIMEOUT_S <= 60


def test_sandbox_browser_never_contacts_a_private_address():
    # The sandbox opens links chosen by scammers. A link to localhost (or to
    # the cloud metadata address, or a home router) must be refused by the
    # browser BEFORE it connects, or the page's contents would be
    # screenshotted back to whoever scanned it. A real server on localhost
    # proves it: it must receive zero requests.
    import http.server
    import threading

    import pytest

    from threadline import sandbox

    if not sandbox.is_available():
        # Plain skip, not a silent pass: CI machines without Chromium
        # report this test as skipped rather than as checked.
        pytest.skip("Chromium is not installed here")

    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html><body>internal admin page</body></html>")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = "http://127.0.0.1:%d/admin" % server.server_address[1]
        result = asyncio.run(sandbox.detonate(url, timeout_ms=10000))
    finally:
        server.shutdown()
        server.server_close()

    assert hits == []
    assert result["screenshot"] is None
    assert result["error"].startswith("blocked")
    assert result["blocked_hosts"] == ["127.0.0.1"]


# --------------------------------------------------------------------------
# chain_after_detonation: the attack chain describes what the sandbox saw
# --------------------------------------------------------------------------

def email_chain():
    return [ChainNode("Sender", "spoofed", BAD),
            ChainNode("Auth Check", "pass", OK),
            ChainNode("Embedded Link", "reset", WARN),
            ChainNode("Redirect", "not traced", INFO),
            ChainNode("Landing Page", "not visited", INFO)]


def page(landed_on, level="none", cross_domain=False, redirects=None, error=""):
    result = skipped_result("https://" + landed_on, landed_on)
    result["error"] = error
    result["threat_level"] = level
    result["cross_domain"] = cross_domain
    result["redirects"] = redirects or []
    return result


def test_chain_shows_where_a_redirect_actually_landed():
    # The bug this fixes: a scan that followed a link and screenshotted the
    # landing page still told the user "Redirect: not traced".
    chain = chain_after_detonation(email_chain(), [page("evil.example", "malicious", True)])
    assert chain[3].sub == "to evil.example"
    assert chain[3].severity == BAD
    assert chain[4].sub == "credential trap"
    assert chain[4].severity == BAD


def test_chain_does_not_colour_a_normal_tracked_link():
    # Newsletter links bounce through a click tracker to the real site. That
    # hop is normal, so it must not paint the chain amber on a clean email.
    chain = chain_after_detonation(email_chain(), [page("ubereats.com", "none", True)])
    assert chain[3].severity == INFO
    assert chain[4].sub == "nothing flagged"
    assert chain[4].severity == OK


def test_chain_describes_the_worst_page_not_the_first():
    # With one clean link and one credential trap, describing the clean one
    # would hide the very thing the user needs to see.
    results = [page("good.example"), page("trap.example", "malicious", True)]
    chain = chain_after_detonation(email_chain(), results)
    assert chain[3].sub == "to trap.example"
    assert chain[4].sub == "credential trap"


def test_chain_says_when_no_page_loaded():
    # A link that errored was not checked; "nothing flagged" there would be
    # a false all-clear.
    chain = chain_after_detonation(email_chain(), [page("dead.example", error="net::ERR")])
    assert chain[3].sub == "not followed"
    assert chain[4].sub == "couldn't load"


def test_chain_keeps_a_suspected_phish_when_nothing_loaded():
    # Phish sites are often taken down within hours. If the page won't load,
    # the suspicion worked out from the link itself is still the best
    # evidence and must not be downgraded to a neutral "couldn't load".
    chain = email_chain()
    chain[4] = ChainNode("Landing Page", "suspected phish", BAD)
    updated = chain_after_detonation(chain, [page("gone.example", error="timeout")])
    assert updated[4].sub == "suspected phish"
    assert updated[4].severity == BAD


def test_chain_leaves_other_steps_alone():
    # Only the two link steps come from the sandbox; sender and auth results
    # came from the headers and must survive untouched.
    chain = chain_after_detonation(email_chain(), [page("a.example")])
    assert chain[0].sub == "spoofed"
    assert chain[1].sub == "pass"
    assert len(chain) == 5


def test_chain_shortens_a_long_landing_domain():
    # The caption sits under a small step marker; a long hostname would push
    # the whole chain row sideways on a phone.
    chain = chain_after_detonation(email_chain(), [page("a" * 40 + ".example", cross_domain=True)])
    assert len(chain[3].sub) == 22


def test_chain_rejects_bad_input():
    # A None here would otherwise surface as an AttributeError deep inside
    # the scan, far from the caller that passed it.
    raised = False
    try:
        chain_after_detonation(email_chain(), None)
    except ValueError:
        raised = True
    assert raised


def test_detect_bot_challenge_and_unverified_chain():
    assert "Cloudflare" in detect_bot_challenge("Just a moment...", "Checking your browser")
    assert detect_bot_challenge("Verify you are human", "") != ""
    assert detect_bot_challenge("Sign in - Example Bank", "Enter your email and password") == ""
    assert detect_bot_challenge("Order Status - Shop", "Please wait just a moment while we load your receipt.") == ""

    bot_page = page("blocked.example", level="unverified", cross_domain=True)
    bot_page["bot_blocked"] = True
    bot_page["bot_challenge_reason"] = "Cloudflare browser check"
    chain = chain_after_detonation(email_chain(), [bot_page])
    assert chain[4].sub == "bot-blocked"
    assert chain[4].severity == INFO

    # Preserve BAD link-heuristic judgment on the attack chain even behind Turnstile.
    bad_chain = email_chain()
    bad_chain[4] = ChainNode("Landing Page", "suspected phish", BAD)
    preserved = chain_after_detonation(bad_chain, [bot_page])
    assert preserved[4].sub == "suspected phish"
    assert preserved[4].severity == BAD

    finding = sandbox_finding(bot_page, "https://blocked.example/login")
    assert finding is not None
    assert finding.severity == INFO
    assert "blocked inspection" in finding.title.lower()
