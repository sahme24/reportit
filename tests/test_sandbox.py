"""Sandbox batching: link ordering, skipped results, and the total time budget.

The budget tests use real asyncio sleeps rather than mocks, so they prove the
cancellation actually happens and not just that a function was called.
"""

import asyncio
import time

from threadline.models import UrlInfo
from threadline.sandbox import prioritize, run_with_budget, skipped_result, sandbox_finding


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
