"""Tests for catphish_mcp.py, the tools OpenCode calls.

Each tool is a plain function, so these call them directly; no MCP client
needed. Nothing here touches the internet: scans run offline, and the
only "network" tool exercised is trace_link on a private address, which
must be refused before any connection is made.
"""

import asyncio

import pytest

# The MCP SDK is only installed for local agent use (requirements-mcp.txt),
# not in CI or the server image, so the whole file is skipped without it
# rather than failing on the import.
pytest.importorskip("mcp")

import catphish_mcp  # noqa: E402  (must come after the skip check above)

SCAM_TEXT = ("ParcelPost: your package is on hold for an unpaid $1.99 redelivery "
             "fee. Pay within 24h to avoid return: https://parcelpost-redeliver.top/p/8KQ2")


def raises_value_error(func, *args, **kwargs):
    # True only if calling func with these arguments raises ValueError.
    try:
        func(*args, **kwargs)
    except ValueError:
        return True
    return False


def test_server_registers_all_five_tools():
    # The agent's instructions name these five tools; if one silently went
    # missing the agent would fall back to guessing instead of checking.
    server = catphish_mcp.build_server()
    tools = asyncio.run(server.list_tools())
    names = []
    for tool in tools:
        names.append(tool.name)
    assert sorted(names) == ["check_link", "domain_age", "open_in_sandbox",
                             "scan_message", "trace_link"]


def test_scan_message_offline_finds_the_scam_signals():
    # The baseline the agent builds on: an offline scan of a parcel-fee
    # text must still flag the .top link and the phone-number sender.
    case = catphish_mcp.scan_message(SCAM_TEXT, kind="sms",
                                     sender="+16045550199", offline=True)
    titles = []
    for f in case["findings"]:
        titles.append(f["title"])
    assert "Full phone number, not a shortcode" in titles
    assert "Suspicious link: parcelpost-redeliver.top" in titles
    assert case["verdict"] in ("SUSPICIOUS", "MALICIOUS")


def test_scan_message_rejects_bad_input():
    # An agent that passes the wrong thing should get a clear error it can
    # read and correct, not a half-empty case it might report as "clean".
    assert raises_value_error(catphish_mcp.scan_message, "")
    assert raises_value_error(catphish_mcp.scan_message, "   ")
    assert raises_value_error(catphish_mcp.scan_message, None)
    assert raises_value_error(catphish_mcp.scan_message, SCAM_TEXT, kind="whatsapp")
    assert raises_value_error(catphish_mcp.scan_message, SCAM_TEXT, kind="sms", sender=5)
    assert raises_value_error(catphish_mcp.scan_message, SCAM_TEXT, offline="yes")


def test_scan_message_rejects_oversized_input():
    # Same 1.5 MB ceiling as the website, so a pasted mailbox export can't
    # tie up the parser.
    huge = "a" * (1_500_000 + 1)
    assert raises_value_error(catphish_mcp.scan_message, huge)


def test_check_link_flags_a_lookalike():
    # paypa1.com is the textbook typosquat; check_link is the agent's
    # zero-cost first look, so it has to catch it with no network.
    result = catphish_mcp.check_link("https://paypa1.com/login")
    assert result["domain"] == "paypa1.com"
    assert "[.]" in result["defanged"]
    assert len(result["flags"]) >= 1
    assert "paypal" in result["flags"][0]


def test_check_link_rejects_empty():
    # An empty link means the agent extracted it wrongly; say so.
    assert raises_value_error(catphish_mcp.check_link, "")
    assert raises_value_error(catphish_mcp.check_link, None)


def test_trace_link_refuses_private_address():
    # The agent runs on the owner's laptop. A scam link to the router or a
    # metadata address must be refused, and the result must say why.
    result = catphish_mcp.trace_link("http://192.168.1.1/admin")
    assert result["stopped"] == "blocked"
    assert result["redirects"] == 0


def test_domain_age_rejects_a_url():
    # RDAP wants a bare domain; passing a full URL would look up nonsense
    # and come back "unknown", which the agent might read as "fine".
    assert raises_value_error(catphish_mcp.domain_age, "https://example.com/path")
    assert raises_value_error(catphish_mcp.domain_age, "")


def test_open_in_sandbox_rejects_empty():
    # Same rule for the most expensive tool: bad input fails fast instead
    # of launching a browser.
    def call_empty():
        return asyncio.run(catphish_mcp.open_in_sandbox(""))
    assert raises_value_error(call_empty)
