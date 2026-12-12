"""Copilot answer presentation: natural periods, deterministic analyst-style answers, and
the grounding check an LLM narrative must pass. Pure; no DB, no network."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.copilot import llm
from app.copilot.format import Period, describe_period, describe_result, format_range, narrative_problem
from app.copilot.intent import _date_range

NOW = datetime(2026, 12, 12, 15, 30)  # a Saturday


def _iso(d: datetime | None) -> str | None:
    return d.isoformat() if d else None


def _period_for(phrase: str) -> str:
    """The period wording for what match_question resolves `phrase` to."""
    dates = _date_range(phrase, NOW)
    return describe_period(_iso(dates.get("date_from")), _iso(dates.get("date_to")), NOW).phrase


# ---- periods ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "phrase,expected",
    [
        ("last 30 days", "over the past 30 days (Nov 12 – Dec 12, 2026)"),
        ("past 7 days", "over the past 7 days (Dec 5 – 12, 2026)"),
        ("last 1 day", "over the past day (Dec 11 – 12, 2026)"),
        ("today", "today (Dec 12, 2026)"),
        ("yesterday", "yesterday (Dec 11, 2026)"),
        ("this week", "so far this week (Dec 7 – 12, 2026)"),
        ("last week", "last week (Nov 30 – Dec 6, 2026)"),
        ("this month", "so far this month (Dec 1 – 12, 2026)"),
        ("last month", "last month (Nov 1 – 30, 2026)"),
        ("this quarter", "so far this quarter (Oct 1 – Dec 12, 2026)"),
        ("this year", "so far this year (Jan 1 – Dec 12, 2026)"),
        ("ever", ""),
    ],
)
def test_relative_phrases_read_naturally(phrase, expected):
    assert _period_for(phrase) == expected


def test_no_raw_iso_dates_in_any_period():
    for phrase in ("last 30 days", "today", "last month", "this year"):
        assert "2026-" not in _period_for(phrase)


def test_explicit_ranges():
    assert describe_period("2026-11-03T00:00:00", None, NOW).phrase == "since Nov 3, 2026"
    assert describe_period("2026-11-03T00:00:00", "2026-11-20T00:00:00", NOW).phrase == (
        "between Nov 3 and Nov 20, 2026")
    assert describe_period("2025-12-20T00:00:00", "2026-01-05T00:00:00", NOW).phrase == (
        "between Dec 20, 2025 and Jan 5, 2026")
    assert describe_period("2026-09-01T00:00:00", "2026-09-30T23:59:59", NOW).phrase == "in September 2026"
    assert describe_period("2026-12-03T00:00:00", "2026-12-03T23:59:59", NOW).phrase == "on Dec 3, 2026"
    assert describe_period(None, "2026-11-20T00:00:00", NOW).phrase == "up to Nov 20, 2026"
    # An LLM-supplied, timezone-aware range is normalized like everything else.
    assert describe_period("2026-11-12T15:30:00Z", None, NOW).phrase.startswith("over the past 30 days")


def test_format_range_across_years():
    assert format_range(datetime(2025, 12, 20), datetime(2026, 1, 5)) == "Dec 20, 2025 – Jan 5, 2026"


def test_lead_capitalizes_or_falls_back_for_all_time():
    assert Period("so far this month (Dec 1 – 12, 2026)").lead.startswith("So far this month")
    assert Period("").lead == "Across all recorded activity"


# ---- deterministic answers ----------------------------------------------------------------

THIRTY = _iso(NOW - timedelta(days=30))


def test_verdict_counts_matches_the_target_example():
    result = {"date_from": THIRTY, "date_to": None,
              "counts": {"malicious": 1, "suspicious": 0, "safe": 1}, "total": 2}
    assert describe_result("verdict_counts", result, NOW) == (
        "Over the past 30 days (Nov 12 – Dec 12, 2026), Cordon analyzed 2 messages: "
        "1 malicious, 0 suspicious, and 1 clean."
    )


def test_verdict_counts_empty_and_all_time():
    empty = {"date_from": THIRTY, "date_to": None,
             "counts": {"malicious": 0, "suspicious": 0, "safe": 0}, "total": 0}
    assert describe_result("verdict_counts", empty, NOW) == (
        "No messages were analyzed over the past 30 days (Nov 12 – Dec 12, 2026).")
    assert describe_result("verdict_counts", {**empty, "date_from": None}, NOW) == (
        "No messages have been analyzed yet.")
    one = {"date_from": None, "date_to": None,
           "counts": {"malicious": 1, "suspicious": 0, "safe": 0}, "total": 1}
    assert describe_result("verdict_counts", one, NOW) == (
        "Across all recorded activity, Cordon analyzed 1 message: 1 malicious, 0 suspicious, and 0 clean.")


def test_framework_coverage_sentence_and_table():
    controls = [
        {"control_id": f"T{i}", "control_name": f"Control {i}", "detection_count": c, "operating": c > 0}
        for i, c in enumerate([4, 0, 2, 2, 1, 1, 1, 0], start=1)
    ]
    result = {"framework": "mitre", "date_from": None, "date_to": None, "framework_name": "MITRE ATT&CK",
              "total_controls": 8, "operating_controls": 6, "coverage_pct": 75.0, "controls": controls}
    answer = describe_result("framework_coverage", result, NOW)
    summary, table, note = answer.split("\n\n")
    assert summary == (
        "Across all recorded activity, 6 of 8 MITRE ATT&CK controls (75%) have at least one supporting detection.")
    rows = table.splitlines()
    assert rows[0] == "| Control | Name | Detections |"
    assert rows[2] == "| T1 | Control 1 | 4 |"
    assert len(rows) == 2 + 5  # top five only
    assert "full list is under Show data" in note


def test_framework_coverage_nothing_operating_has_no_table():
    result = {"framework": "nist", "date_from": None, "date_to": None, "framework_name": "NIST CSF 2.0",
              "total_controls": 3, "operating_controls": 0, "coverage_pct": 0.0,
              "controls": [{"control_id": "A", "control_name": "x", "detection_count": 0, "operating": False}]}
    assert describe_result("framework_coverage", result, NOW) == (
        "Across all recorded activity, 0 of 3 NIST CSF 2.0 controls (0%) have at least one supporting detection.")


def test_target_lookup_hit_and_miss():
    miss = {"recipient": "alice@example.com", "date_from": None, "date_to": None, "hit_count": 0}
    assert describe_result("target_lookup", miss, NOW) == (
        "alice@example.com has not been targeted by any suspicious or malicious message.")
    hit = {**miss, "date_from": THIRTY, "hit_count": 3, "top_indicator_title": "Credential request",
           "flagged_for_training": True, "recommendation": None}
    assert describe_result("target_lookup", hit, NOW) == (
        "Over the past 30 days (Nov 12 – Dec 12, 2026), alice@example.com was targeted by "
        "3 suspicious or malicious messages.\n\n"
        "Most common indicator: Credential request\nMicro-training: Flagged"
    )


def test_top_indicators_leader_tie_and_table():
    result = {"date_from": None, "date_to": None, "top_indicators": [
        {"indicator_id": "A", "title": "Urgency", "count": 4},
        {"indicator_id": "B", "title": "SPF fail", "count": 1},
    ]}
    assert describe_result("top_indicators", result, NOW) == (
        "Across all recorded activity, the most frequently triggered indicator was Urgency, in 4 cases.\n\n"
        "| Rank | Indicator | Cases |\n|---|---|---|\n| 1 | Urgency | 4 |\n| 2 | SPF fail | 1 |"
    )
    tied = {**result, "top_indicators": [{"indicator_id": "A", "title": "Urgency", "count": 2},
                                         {"indicator_id": "B", "title": "SPF fail", "count": 2}]}
    assert describe_result("top_indicators", tied, NOW).startswith(
        "Across all recorded activity, Urgency and SPF fail were tied as the most frequently "
        "triggered indicators, each in 2 cases.")
    single = {**result, "top_indicators": result["top_indicators"][:1]}
    assert "|" not in describe_result("top_indicators", single, NOW)


def test_indicator_count_and_unsupported():
    result = {"indicator_id": "CREDENTIAL_REQUEST", "date_from": THIRTY, "date_to": None, "count": 1}
    assert describe_result("indicator_case_count", result, NOW) == (
        "Over the past 30 days (Nov 12 – Dec 12, 2026), 1 case triggered CREDENTIAL_REQUEST.")
    assert describe_result("indicator_case_count", {**result, "count": 0}, NOW) == (
        "No cases triggered CREDENTIAL_REQUEST over the past 30 days (Nov 12 – Dec 12, 2026).")
    assert describe_result("unsupported_question", {"answerable": False, "reason": "No weather data"}, NOW) == (
        "That question can't be answered from Cordon's data. No weather data.")


@pytest.mark.parametrize("template", ["verdict_counts", "top_indicators", "target_lookup",
                                      "indicator_case_count", "framework_coverage"])
def test_no_dash_lists_or_filler_in_any_answer(template):
    results = {
        "verdict_counts": {"date_from": THIRTY, "counts": {"malicious": 1, "suspicious": 2, "safe": 3}, "total": 6},
        "top_indicators": {"top_indicators": [{"title": "A", "count": 2}, {"title": "B", "count": 1}]},
        "target_lookup": {"recipient": "a@b.co", "hit_count": 2, "top_indicator_title": "X"},
        "indicator_case_count": {"indicator_id": "X_Y", "count": 2},
        "framework_coverage": {"framework_name": "SOC 2", "total_controls": 2, "operating_controls": 1,
                               "coverage_pct": 50.0, "controls": [{"control_id": "CC7.2", "control_name": "n",
                                                                   "detection_count": 1}]},
    }
    answer = describe_result(template, results[template], NOW)
    assert not any(line.lstrip().startswith(("- ", "* ")) for line in answer.splitlines())
    assert "Based on" not in answer and "2026-" not in answer
    assert narrative_problem(answer, results[template],
                             describe_period(results[template].get("date_from"), None, NOW)) is None


# ---- grounding check ----------------------------------------------------------------------

RESULT = {"date_from": THIRTY, "date_to": None, "counts": {"malicious": 1, "suspicious": 0, "safe": 1}, "total": 2}
PERIOD = describe_period(THIRTY, None, NOW)


def test_grounded_narrative_passes():
    good = ("Over the past 30 days (Nov 12 – Dec 12, 2026), Cordon analyzed 2 messages: "
            "1 malicious, 0 suspicious, and 1 clean.\n\n| Verdict | Count |\n|---|---|\n| Malicious | 1 |")
    assert narrative_problem(good, RESULT, PERIOD) is None


@pytest.mark.parametrize(
    "narrative,why",
    [
        ("Over the past 30 days, Cordon analyzed 3 messages.", "figures not in the data: 3"),
        ("Over the past 30 days, 50% of messages were malicious.", "figures not in the data: 50"),
        ("Over the past 30 days, Cordon analyzed 2 messages \U0001F6E1️.", "emoji"),
        ("Based on the available data, Cordon analyzed 2 messages.", "filler opener"),
        ("   ", "empty"),
    ],
)
def test_ungrounded_or_off_tone_narrative_is_rejected(narrative, why):
    assert narrative_problem(narrative, RESULT, PERIOD) == why


def test_table_ranks_are_allowed():
    result = {"top_indicators": [{"title": "A", "count": 7}, {"title": "B", "count": 7}, {"title": "C", "count": 7}]}
    text = "Across all recorded activity, A, B and C each appeared in 7 cases.\n\n| 1 | A | 7 |\n| 3 | C | 7 |"
    assert narrative_problem(text, result, Period("")) is None


def test_narrate_falls_back_when_the_model_invents_a_figure(monkeypatch):
    monkeypatch.setattr(llm, "_call_anthropic_for_narration",
                        lambda **kw: "Over the past 30 days, Cordon analyzed 9999 messages.")
    assert llm.narrate("q", "verdict_counts", RESULT, period=PERIOD, model="m", api_key="k") is None


def test_narrate_passes_a_grounded_answer_and_the_period(monkeypatch):
    seen = {}

    def fake(**kw):
        seen.update(kw)
        return "Over the past 30 days (Nov 12 – Dec 12, 2026), Cordon analyzed 2 messages."

    monkeypatch.setattr(llm, "_call_anthropic_for_narration", fake)
    out = llm.narrate("how many?", "verdict_counts", RESULT, period=PERIOD, model="m", api_key="k")
    assert out.startswith("Over the past 30 days")
    assert "Period covered (use this wording): over the past 30 days (Nov 12 – Dec 12, 2026)" in (
        seen["user_content"])
    assert "<user_question>\nhow many?\n</user_question>" in seen["user_content"]


def test_narration_prompt_carries_the_house_rules():
    prompt = llm.NARRATION_SYSTEM_PROMPT
    for rule in ("Use ONLY the figures", "No emojis", "Based on the available data", "never describe a trend",
                 "pipe table", "Never a dash or bullet list"):
        assert rule in prompt
