"""Presentation helpers for copilot answers: natural-language periods, the deterministic
analyst-style answer for every template, and the grounding check applied to an LLM
narrative before it is shown.

Pure (no DB, no network). The query layer (app.copilot.templates) is untouched: this
module only reads the result dict a whitelisted template already produced.

House style for every answer, LLM or not:
- one plain-English summary sentence first, naming the period naturally
  ("over the past 30 days (Nov 12 – Dec 12, 2026)");
- several figures go in a compact pipe table or "Label: value" lines, not a dash list;
- measured and factual: no emojis, no filler, no trend language (no template returns a
  time series, so the data can never support one).
"""

from __future__ import annotations

import calendar
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from app.core.time import to_naive_utc

_DASH = "–"  # en dash, spaced, as in "Nov 12 – Dec 12, 2026"
_ALL_TIME_LEAD = "Across all recorded activity"
_TOLERANCE = timedelta(hours=1)  # "now" at narration vs. at routing differ by milliseconds
_TABLE_ROWS = 5


# ---- periods ----------------------------------------------------------------------------


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return to_naive_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


def _day(d: datetime, *, year: bool = True) -> str:
    return f"{d:%b} {d.day}, {d.year}" if year else f"{d:%b} {d.day}"


def format_range(start: datetime, end: datetime) -> str:
    """"Dec 12, 2026" / "Nov 1 – 30, 2026" / "Nov 12 – Dec 12, 2026" / "Dec 20, 2025 – Jan 5, 2026"."""
    if start.date() == end.date():
        return _day(start)
    if start.year != end.year:
        return f"{_day(start)} {_DASH} {_day(end)}"
    if start.month == end.month:
        return f"{start:%b} {start.day} {_DASH} {end.day}, {end.year}"
    return f"{_day(start, year=False)} {_DASH} {_day(end)}"


def _midnight(d: datetime) -> bool:
    return d.hour == 0 and d.minute == 0 and d.second == 0 and d.microsecond == 0


def _close(a: datetime, b: datetime) -> bool:
    return abs(a - b) <= _TOLERANCE


@dataclass(frozen=True)
class Period:
    """`phrase` reads mid-sentence ("over the past 30 days (Nov 12 – Dec 12, 2026)");
    empty means all time. `lead` is the same phrase opening a sentence."""

    phrase: str

    @property
    def all_time(self) -> bool:
        return not self.phrase

    @property
    def lead(self) -> str:
        return self.phrase[0].upper() + self.phrase[1:] if self.phrase else _ALL_TIME_LEAD


def describe_period(date_from: str | None, date_to: str | None, now: datetime) -> Period:
    now = to_naive_utc(now)
    start, end = _parse(date_from), _parse(date_to)
    if start is None and end is None:
        return Period("")
    if start is None:
        return Period(f"up to {_day(end)}")

    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if end is None or _close(end, now):
        span = format_range(start, now)
        if start == today:
            return Period(f"today ({_day(now)})")
        if start == today.replace(day=1):
            return Period(f"so far this month ({span})")
        if start == today - timedelta(days=today.weekday()):
            return Period(f"so far this week ({span})")
        if start == today.replace(month=1, day=1):
            return Period(f"so far this year ({span})")
        if start == today.replace(month=3 * ((today.month - 1) // 3) + 1, day=1):
            return Period(f"so far this quarter ({span})")
        days = round((now - start) / timedelta(days=1))
        if days >= 1 and _close(now - timedelta(days=days), start):
            return Period(f"over the past {'day' if days == 1 else f'{days} days'} ({span})")
        return Period(f"since {_day(start)}")

    if _midnight(start) and start.date() == end.date():
        if start == today - timedelta(days=1):
            return Period(f"yesterday ({_day(start)})")
        return Period(f"on {_day(start)}")
    last_day = calendar.monthrange(start.year, start.month)[1]
    if _midnight(start) and start.day == 1 and (end.year, end.month, end.day) == (start.year, start.month, last_day):
        previous = (today.replace(day=1) - timedelta(days=1))
        if (start.year, start.month) == (previous.year, previous.month):
            return Period(f"last month ({format_range(start, end)})")
        return Period(f"in {start:%B} {start.year}")
    week_start = today - timedelta(days=today.weekday())
    if start == week_start - timedelta(days=7) and end.date() == (week_start - timedelta(days=1)).date():
        return Period(f"last week ({format_range(start, end)})")
    if start.year == end.year:
        return Period(f"between {_day(start, year=False)} and {_day(end)}")
    return Period(f"between {_day(start)} and {_day(end)}")


# ---- deterministic answers --------------------------------------------------------------


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _cell(value: object) -> str:
    return str(value).replace("|", "/").replace("\n", " ").strip()


def _table(header: list[str], rows: list[list[object]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(_cell(v) for v in row) + " |" for row in rows]
    return "\n".join(lines)


def _join(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + f" and {names[-1]}"


def _none_sentence(subject_past: str, subject_perfect: str, period: Period) -> str:
    """"No messages were analyzed over the past 30 days (...)." / "No messages have been analyzed yet." """
    return f"{subject_perfect} yet." if period.all_time else f"{subject_past} {period.phrase}."


def describe_result(template_name: str, result: dict, now: datetime | None = None) -> str:
    """An analyst-style answer built only from `result`'s own figures."""
    period = describe_period(result.get("date_from"), result.get("date_to"), now or datetime.utcnow())

    if template_name == "verdict_counts":
        counts = result.get("counts", {})
        total = result.get("total", 0)
        if not total:
            return _none_sentence("No messages were analyzed", "No messages have been analyzed", period)
        return (
            f"{period.lead}, Cordon analyzed {_plural(total, 'message')}: "
            f"{counts.get('malicious', 0)} malicious, {counts.get('suspicious', 0)} suspicious, "
            f"and {counts.get('safe', 0)} clean."
        )

    if template_name == "framework_coverage":
        if result.get("error"):
            return f"Coverage for {result.get('framework', 'that framework')} is not available: {result['error']}"
        name, total, operating = result["framework_name"], result["total_controls"], result["operating_controls"]
        answer = (
            f"{period.lead}, {operating} of {total} {name} controls ({result['coverage_pct']:g}%) "
            f"{'has' if operating == 1 else 'have'} at least one supporting detection."
        )
        evidenced = sorted(
            (c for c in result.get("controls", []) if c.get("detection_count")),
            key=lambda c: (-c["detection_count"], c["control_id"]),
        )
        if evidenced:
            shown = evidenced[:_TABLE_ROWS]
            answer += "\n\n" + _table(
                ["Control", "Name", "Detections"],
                [[c["control_id"], c["control_name"], c["detection_count"]] for c in shown],
            )
            if len(evidenced) > len(shown):
                answer += (
                    f"\n\nShowing the {len(shown)} controls with the most detections; "
                    "the full list is under Show data."
                )
        return answer

    if template_name == "target_lookup":
        recipient = result.get("recipient")
        hits = result.get("hit_count", 0)
        if not hits:
            if period.all_time:
                return f"{recipient} has not been targeted by any suspicious or malicious message."
            return f"{recipient} was not targeted by any suspicious or malicious message {period.phrase}."
        answer = f"{period.lead}, {recipient} was targeted by {_plural(hits, 'suspicious or malicious message')}."
        lines = []
        if result.get("top_indicator_title"):
            lines.append(f"Most common indicator: {result['top_indicator_title']}")
        lines.append(f"Micro-training: {'Flagged' if result.get('flagged_for_training') else 'Not flagged'}")
        if result.get("recommendation"):
            lines.append(f"Recommendation: {result['recommendation']}")
        return answer + "\n\n" + "\n".join(lines)

    if template_name == "top_indicators":
        top = result.get("top_indicators", [])
        if not top:
            return _none_sentence("No indicators were triggered", "No indicators have been triggered", period)
        best = top[0]["count"]
        leaders = [item["title"] for item in top if item["count"] == best]
        if len(leaders) == 1:
            answer = (
                f"{period.lead}, the most frequently triggered indicator was {leaders[0]}, "
                f"in {_plural(best, 'case')}."
            )
        else:
            answer = (
                f"{period.lead}, {_join(leaders)} were tied as the most frequently triggered "
                f"indicators, each in {_plural(best, 'case')}."
            )
        if len(top) > 1:
            answer += "\n\n" + _table(
                ["Rank", "Indicator", "Cases"],
                [[rank, item["title"], item["count"]] for rank, item in enumerate(top, start=1)],
            )
        return answer

    if template_name == "indicator_case_count":
        count = result.get("count", 0)
        indicator = result.get("indicator_id")
        if not count:
            return _none_sentence(f"No cases triggered {indicator}", f"No cases have triggered {indicator}", period)
        return f"{period.lead}, {_plural(count, 'case')} triggered {indicator}."

    if template_name == "unsupported_question":
        reason = str(result.get("reason", "")).strip()
        if reason and reason[-1] not in ".!?":
            reason += "."
        return f"That question can't be answered from Cordon's data. {reason}".strip()

    return "The retrieved figures are under Show data."


# ---- grounding check for LLM narratives -------------------------------------------------

_NUMBER_RE = re.compile(r"\d+(?:[.,]\d+)*")
_EMOJI_RE = re.compile(
    "[\U0001F000-\U0001FAFF☀-➿⬀-⯿️]"
)
_FILLER_OPENERS = (
    "based on", "according to", "looking at", "sure", "certainly", "great question",
    "here is", "here's", "of course",
)


def _numbers(text: str) -> set[str]:
    out = set()
    for raw in _NUMBER_RE.findall(text):
        value = raw.replace(",", "")
        out.add(value)
        if value.endswith(".0"):
            out.add(value[:-2])
    return out


def narrative_problem(narrative: str, result: dict, period: Period) -> str | None:
    """Why an LLM narrative can't be shown, or None. Every number in it must appear in the
    retrieved figures or the period wording (table ranks are allowed too); no emojis, no
    filler opener. Any problem means the deterministic answer is shown instead."""
    text = narrative.strip()
    if not text:
        return "empty"
    if _EMOJI_RE.search(text):
        return "emoji"
    if text.lower().startswith(_FILLER_OPENERS):
        return "filler opener"
    allowed = _numbers(json.dumps(result, default=str)) | _numbers(period.phrase)
    longest = max((len(v) for v in result.values() if isinstance(v, list)), default=0)
    allowed |= {str(rank) for rank in range(1, longest + 1)}
    invented = sorted(_numbers(text) - allowed)
    if invented:
        return f"figures not in the data: {', '.join(invented[:5])}"
    return None
