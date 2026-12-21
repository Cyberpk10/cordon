"""Application configuration."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field

from dotenv import load_dotenv

# Loads variables from a local .env file (if present) into os.environ. Real
# environment variables already set (shell, CI) always take precedence —
# load_dotenv() defaults to override=False. .env itself is gitignored; see
# .env.example for the documented set of variables.
load_dotenv()

_TRUTHY = {"1", "true", "yes", "on"}


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in _TRUTHY


def _normalize_database_url(url: str) -> str:
    """Managed Postgres providers (Render, Heroku, ...) hand back a bare `postgres://` or
    `postgresql://` connection string, which implies SQLAlchemy's legacy default driver
    (psycopg2). This app depends on psycopg (v3, via `psycopg[binary]`) instead — without
    this rewrite, `create_engine()` tries to import psycopg2 (not installed) and crashes
    immediately at process startup, before the app or Alembic ever run."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


@dataclass
class Settings:
    # M8 Stage 1 (production hosting). "development" locally by default; Render sets this to
    # "production", which gates HTTPS enforcement in app.main.
    environment: str = field(default_factory=lambda: os.environ.get("ENVIRONMENT", "development"))
    log_level: str = field(default_factory=lambda: os.environ.get("LOG_LEVEL", "INFO"))

    # Local dev convenience: POST /api/auth/dev-login seeds a fixed local admin account and
    # hands back a real, fully-privileged session with NO credential check at all - so this
    # is gated by TWO independent checks, not just this flag (see
    # app.api.routes.auth._ensure_dev_autologin_allowed): this must be explicitly turned on
    # (off by default, same as every other opt-in feature in this file) AND `environment`
    # must not be "production" (checked unconditionally, regardless of this flag's value) -
    # the endpoint 404s unless both hold. Never set this in a production deployment.
    enable_dev_autologin: bool = field(
        default_factory=lambda: _env_bool("ENABLE_DEV_AUTOLOGIN", False)
    )

    # Security fix: the password-reset response used to carry the reset link (and the invite
    # response the invite link) because email delivery was stubbed. Returning a reset link to
    # the caller is an unauthenticated account takeover, so it is now OFF by default and is
    # structurally refused when ENVIRONMENT=production no matter what this is set to (see
    # app.auth.links.expose_reset_link). Local dev that wants the link in the response (the
    # frontend's forgot-password screen uses it) sets EXPOSE_AUTH_LINKS=true.
    expose_auth_links: bool = field(
        default_factory=lambda: _env_bool("EXPOSE_AUTH_LINKS", False)
    )

    # How many reverse proxies sit in front of the app and append to X-Forwarded-For (Render's
    # edge = 1). The client IP is the Nth entry from the RIGHT of that header, the one a
    # trusted proxy wrote; everything to its left is client-supplied and spoofable. See
    # app.core.client_ip. Verify on a real deployment before relying on it.
    trusted_proxy_hops: int = field(
        default_factory=lambda: max(1, int(os.environ.get("TRUSTED_PROXY_HOPS", "1")))
    )

    # Comma-separated allowed CORS origins, e.g. the deployed Vercel URL in production. Falls
    # back to the local Vite dev server origins when unset, so local dev is unaffected.
    cors_origins: list[str] = field(
        default_factory=lambda: [
            o.strip() for o in os.environ.get("CORS_ALLOWED_ORIGINS", "").split(",") if o.strip()
        ]
        or ["http://localhost:5173", "http://127.0.0.1:5173"]
    )
    max_upload_bytes: int = 10 * 1024 * 1024  # 10 MiB
    # Security review (M8 Stage 4): a hard ceiling on ANY request body, enforced from the
    # declared Content-Length before Starlette/FastAPI reads a single byte of it (see
    # app.main's MaxBodySizeMiddleware) — every route below this already re-checks its own,
    # tighter limit (e.g. max_upload_bytes) AFTER reading the body, which is too late to stop
    # an oversized request from being fully buffered/spooled first. Generous headroom over
    # max_upload_bytes for multipart/JSON framing overhead, not meant to be tuned per-route.
    max_request_body_bytes: int = 20 * 1024 * 1024  # 20 MiB

    # LLM reasoning layer (M2): off by default so the app and test suite stay
    # fully offline and deterministic unless explicitly opted in.
    enable_llm_reasoning: bool = field(
        default_factory=lambda: _env_bool("ENABLE_LLM_REASONING", False)
    )
    llm_model: str = field(
        default_factory=lambda: os.environ.get("ANTHROPIC_MODEL", "claude-haiku-4-5")
    )

    # Persistence (M3/Stage 2). SQLite by default so the app and test suite run with zero
    # setup; point DATABASE_URL at the docker-compose Postgres for a real deployment.
    database_url: str = field(
        default_factory=lambda: _normalize_database_url(
            os.environ.get("DATABASE_URL", "sqlite:///./aegis.db")
        )
    )
    # Raw .eml files are stored on disk (never in the DB) and purged after this many days —
    # only a path pointer lives in the `cases` table.
    raw_email_storage_dir: str = field(
        default_factory=lambda: os.environ.get("RAW_EMAIL_STORAGE_DIR", "./data/raw_emails")
    )
    raw_email_retention_days: int = field(
        default_factory=lambda: int(os.environ.get("RAW_EMAIL_RETENTION_DAYS", "30"))
    )

    # Audit Mode (M4 Stage 1). Generated evidence-pack PDF/JSON files live here — under
    # backend/data/ by default, already covered by .gitignore.
    audit_report_storage_dir: str = field(
        default_factory=lambda: os.environ.get("AUDIT_REPORT_STORAGE_DIR", "./data/audit_reports")
    )

    # Closed-loop remediation + targeted training (M4 Stage 3). A recipient hit by this
    # many non-safe cases gets flagged for a stored micro-training recommendation.
    target_training_threshold: int = field(
        default_factory=lambda: int(os.environ.get("TARGET_TRAINING_THRESHOLD", "3"))
    )

    # Natural-language threat copilot (M4 Stage 4). Off by default — separate from
    # enable_llm_reasoning since this is a broader, cross-case data-access surface than
    # the single-email analyst narrative, and a deployer should opt into it independently.
    enable_copilot: bool = field(default_factory=lambda: _env_bool("ENABLE_COPILOT", False))

    # Intrusion & data-exfiltration detection (M5 Stage 1). How far back from an actor's
    # latest event in an ingest batch the detection engine looks for correlated activity
    # (brute force, mass access, etc). Anchored to event timestamps, not wall-clock.
    intrusion_lookback_hours: int = field(
        default_factory=lambda: int(os.environ.get("INTRUSION_LOOKBACK_HOURS", "24"))
    )
    # Static business-hours window (UTC, 24h clock) for the off-hours-access detector.
    business_hours_start: int = field(
        default_factory=lambda: int(os.environ.get("BUSINESS_HOURS_START", "8"))
    )
    business_hours_end: int = field(
        default_factory=lambda: int(os.environ.get("BUSINESS_HOURS_END", "18"))
    )
    # Data-exfiltration thresholds: a single transfer/download over this many bytes to a
    # non-allowlisted destination, or a single db_query export over this many bytes, fires.
    exfil_large_transfer_bytes: int = field(
        default_factory=lambda: int(os.environ.get("EXFIL_LARGE_TRANSFER_BYTES", str(500_000_000)))
    )
    exfil_large_db_export_bytes: int = field(
        default_factory=lambda: int(
            os.environ.get("EXFIL_LARGE_DB_EXPORT_BYTES", str(200_000_000))
        )
    )
    # Comma-separated list of transfer/download targets considered "known" destinations
    # (never flagged as exfiltration regardless of size). Empty by default — everything is
    # "unfamiliar" until a deployer allowlists their own known-good destinations.
    exfil_allowlisted_destinations: list[str] = field(
        default_factory=lambda: [
            d.strip()
            for d in os.environ.get("EXFIL_ALLOWLISTED_DESTINATIONS", "").split(",")
            if d.strip()
        ]
    )

    # Cross-actor / coordinated-campaign correlation (Stage 1 detection hardening). See
    # app.detections.cross_actor. Distinct from brute_force's own per-actor sub-window —
    # this counts distinct ACTORS sharing a source-IP /24 subnet, not one actor's own
    # failures.
    cross_actor_spray_window_minutes: int = field(
        default_factory=lambda: int(os.environ.get("CROSS_ACTOR_SPRAY_WINDOW_MINUTES", "15"))
    )
    # Minimum distinct actors failing auth from the same /24 subnet within the window above
    # before this is treated as a spray rather than a handful of ordinary users mistyping a
    # password from a shared office/VPN NAT IP.
    cross_actor_spray_min_actors: int = field(
        default_factory=lambda: int(os.environ.get("CROSS_ACTOR_SPRAY_MIN_ACTORS", "8"))
    )
    # Minimum number of independently non-safe actors, correlated via a shared source-IP /24
    # subnet drawn only from each actor's own triggering evidence events (never their
    # incidental/benign traffic), within the same ingestion batch, before their individual
    # incidents are merged into one coordinated-attack incident.
    coordinated_attack_min_actors: int = field(
        default_factory=lambda: int(os.environ.get("COORDINATED_ATTACK_MIN_ACTORS", "3"))
    )

    # Cumulative-volume exfiltration (Stage 1 detection hardening). Rolling window,
    # meaningfully longer than intrusion_lookback_hours (24h), that a "low and slow" exfil
    # spread across many small transfers/downloads would otherwise evade entirely (each
    # daily ingest batch's 24h window never overlaps the previous day's).
    exfil_cumulative_window_days: int = field(
        default_factory=lambda: int(os.environ.get("EXFIL_CUMULATIVE_WINDOW_DAYS", "7"))
    )
    # Total data_transfer/file_download bytes to non-allowlisted destinations within the
    # rolling window above before this fires — well under exfil_large_transfer_bytes (500MB)
    # since the whole point is catching volume that never crosses that single-event bar.
    exfil_cumulative_volume_bytes: int = field(
        default_factory=lambda: int(
            os.environ.get("EXFIL_CUMULATIVE_VOLUME_BYTES", str(250_000_000))
        )
    )
    # Requires at least this many qualifying transfers before firing — a single moderately
    # large (but sub-500MB) transfer isn't "low and slow structuring," it's just one
    # transfer; DATA_EXFIL_LARGE_TRANSFER already covers genuinely large single events.
    exfil_cumulative_min_transfers: int = field(
        default_factory=lambda: int(os.environ.get("EXFIL_CUMULATIVE_MIN_TRANSFERS", "2"))
    )

    # Detection max-out Stage C — multi-window cumulative exfiltration
    # (app.detections.cumulative_exfiltration). The settings above (7 days / 250MB) are the
    # "short" tier, unchanged. These add two longer tiers evaluated at the same time so
    # pacing transfers beyond the short window's reach (e.g. every 12 days) still gets
    # caught once enough of them accumulate over a month or a quarter — exfil_cumulative_
    # min_transfers is shared across all three tiers (window length differentiates
    # strictness, not transfer count).
    exfil_cumulative_window_days_medium: int = field(
        default_factory=lambda: int(os.environ.get("EXFIL_CUMULATIVE_WINDOW_DAYS_MEDIUM", "30"))
    )
    exfil_cumulative_volume_bytes_medium: int = field(
        default_factory=lambda: int(
            os.environ.get("EXFIL_CUMULATIVE_VOLUME_BYTES_MEDIUM", str(600_000_000))
        )
    )
    exfil_cumulative_window_days_long: int = field(
        default_factory=lambda: int(os.environ.get("EXFIL_CUMULATIVE_WINDOW_DAYS_LONG", "90"))
    )
    exfil_cumulative_volume_bytes_long: int = field(
        default_factory=lambda: int(
            os.environ.get("EXFIL_CUMULATIVE_VOLUME_BYTES_LONG", str(1_000_000_000))
        )
    )
    # Ratio weighting: heavy but mostly-legitimate data movement (most of it to allowlisted
    # destinations) shouldn't score at full strength just because a wide window is large
    # enough to also see a smaller non-allowlisted side-channel. Weight reaches 1.0 once
    # non-allowlisted transfers make up at least this share of the actor's total transfer
    # volume in the firing window...
    exfil_cumulative_ratio_full_weight_at: float = field(
        default_factory=lambda: float(
            os.environ.get("EXFIL_CUMULATIVE_RATIO_FULL_WEIGHT_AT", "0.5")
        )
    )
    # ...and never drops below this floor — a low-ratio actor still surfaces the finding at
    # reduced confidence, rather than being suppressed outright.
    exfil_cumulative_ratio_min_weight: float = field(
        default_factory=lambda: float(os.environ.get("EXFIL_CUMULATIVE_RATIO_MIN_WEIGHT", "0.4"))
    )

    # Per-account sender-history-aware phishing detection (M8 Stage 3a). How far back
    # app.sender_history.loader looks at an account's own past Case rows to build its
    # correspondence-history snapshot.
    sender_history_lookback_days: int = field(
        default_factory=lambda: int(os.environ.get("SENDER_HISTORY_LOOKBACK_DAYS", "180"))
    )
    # A domain must appear in at least this many past cases...
    sender_history_established_min_occurrences: int = field(
        default_factory=lambda: int(
            os.environ.get("SENDER_HISTORY_ESTABLISHED_MIN_OCCURRENCES", "3")
        )
    )
    # ...spanning at least this many real days (not all in one burst) before it counts as
    # ESTABLISHED — the comparison basis for LOOKALIKE_OF_KNOWN_SENDER. Guards against a
    # single prior email (possibly the attacker's own reconnaissance message) seeding a
    # trusted baseline for a later look-alike attack against itself.
    sender_history_established_min_span_days: int = field(
        default_factory=lambda: int(
            os.environ.get("SENDER_HISTORY_ESTABLISHED_MIN_SPAN_DAYS", "1")
        )
    )

    # Threat-intelligence enrichment Stage 1 (app.threat_intel) — multi-feed hostname/URL/IP
    # cross-reference (LINK_KNOWN_MALICIOUS, SENDER_DOMAIN_KNOWN_BAD,
    # SENDER_IP_KNOWN_MALICIOUS, EVENT_IP_KNOWN_MALICIOUS). One shared flag covers all four
    # checks — they all read the same static snapshot, so there's no reason to toggle them
    # independently. Zero-network, on by default like every other purely-offline indicator.
    # Replaces the old, narrower enable_known_bad_url_list (M8 Stage 3a, PhishTank-only).
    enable_threat_intel_indicators: bool = field(
        default_factory=lambda: _env_bool("ENABLE_THREAT_INTEL_INDICATORS", True)
    )

    # Newly-registered-domain heuristic proxy (M8 Stage 3a) — a zero-network domain-entropy
    # signal, NOT a real WHOIS/RDAP registration-age check (that would require a live
    # outbound call the analyzer deliberately never makes). See
    # app.indicators.domain_age_heuristic.
    enable_newly_registered_domain_heuristic: bool = field(
        default_factory=lambda: _env_bool("ENABLE_NEWLY_REGISTERED_DOMAIN_HEURISTIC", True)
    )
    newly_registered_domain_entropy_threshold: float = field(
        default_factory=lambda: float(
            os.environ.get("NEWLY_REGISTERED_DOMAIN_ENTROPY_THRESHOLD", "3.0")
        )
    )

    # Behavioral baselines / UEBA (M5 Stage 2). Cold-start gates: an actor's baseline isn't
    # trusted over the Stage 1 static thresholds until it has this much history.
    baseline_min_events_for_hours: int = field(
        default_factory=lambda: int(os.environ.get("BASELINE_MIN_EVENTS_FOR_HOURS", "5"))
    )
    # An hour-of-day must have been seen at least this many times to count as "typical".
    baseline_min_hour_occurrences: int = field(
        default_factory=lambda: int(os.environ.get("BASELINE_MIN_HOUR_OCCURRENCES", "2"))
    )
    baseline_min_events_for_location: int = field(
        default_factory=lambda: int(os.environ.get("BASELINE_MIN_EVENTS_FOR_LOCATION", "5"))
    )
    # Minimum days of daily_volume history before the volume baseline is trusted over the
    # Stage 1 static count/distinct-target thresholds.
    baseline_min_days_for_volume: int = field(
        default_factory=lambda: int(os.environ.get("BASELINE_MIN_DAYS_FOR_VOLUME", "5"))
    )
    # A day's file-access volume fires if it exceeds mean + this-many-stddevs of the actor's
    # rolling daily_volume history.
    baseline_volume_stddev_multiplier: float = field(
        default_factory=lambda: float(os.environ.get("BASELINE_VOLUME_STDDEV_MULTIPLIER", "3.0"))
    )
    # Rolling window size (days) for daily_volume — oldest days are dropped as new ones are
    # added, so the baseline can adapt if an actor's normal workload genuinely changes.
    baseline_daily_volume_window_days: int = field(
        default_factory=lambda: int(os.environ.get("BASELINE_DAILY_VOLUME_WINDOW_DAYS", "30"))
    )

    # Detection max-out Stage B — resource-sensitivity tagging (app.baselines.
    # resource_sensitivity). Comma-separated path prefixes (case-insensitive) per class;
    # a target matching any prefix in a class counts as that class for baseline/detection
    # purposes. Empty by default would mean nothing is ever sensitive — each has a sensible
    # default matching this codebase's own event-fixture convention (finance/, hr/, legal/
    # top-level folders).
    sensitive_resource_prefixes_finance: list[str] = field(
        default_factory=lambda: [
            p.strip().lower()
            for p in os.environ.get("SENSITIVE_RESOURCE_PREFIXES_FINANCE", "finance/").split(",")
            if p.strip()
        ]
    )
    sensitive_resource_prefixes_hr: list[str] = field(
        default_factory=lambda: [
            p.strip().lower()
            for p in os.environ.get("SENSITIVE_RESOURCE_PREFIXES_HR", "hr/").split(",")
            if p.strip()
        ]
    )
    sensitive_resource_prefixes_legal: list[str] = field(
        default_factory=lambda: [
            p.strip().lower()
            for p in os.environ.get("SENSITIVE_RESOURCE_PREFIXES_LEGAL", "legal/").split(",")
            if p.strip()
        ]
    )

    # Detection max-out Stage B — first-time sensitive-class access
    # (app.detections.sensitive_resource_access). Cold-start gate: an actor's baseline isn't
    # trusted to say "this class is new for them" until it has this much history — otherwise
    # a brand-new actor's very first activity (which is trivially "new" in every class) would
    # flag constantly.
    baseline_min_events_for_resource_class: int = field(
        default_factory=lambda: int(os.environ.get("BASELINE_MIN_EVENTS_FOR_RESOURCE_CLASS", "5"))
    )

    # Detection max-out Stage B — anti-poisoning ramp detection (app.baselines.aggregation.
    # evaluate_ramp_anomaly, app.detections.baseline_ramp). Closes the gap where a gradual,
    # multi-week increase never crosses the single-day mean+stddev check because the TREND
    # itself, not any one day, is the anomaly.
    baseline_min_days_for_ramp: int = field(
        default_factory=lambda: int(os.environ.get("BASELINE_MIN_DAYS_FOR_RAMP", "10"))
    )
    # Raw daily-volume ramp fires if the recent half of the window's mean is at least this
    # many times the early half's mean. Weighted low on its own (see baseline_ramp.py) since
    # organic volume growth is common and often benign.
    baseline_ramp_ratio_threshold: float = field(
        default_factory=lambda: float(os.environ.get("BASELINE_RAMP_RATIO_THRESHOLD", "1.5"))
    )
    # Sensitive-access-ratio ramp fires if the recent half's mean sensitive-share is at least
    # this many percentage points (0-1 scale) above the early half's. Weighted higher than the
    # raw-volume ramp — a rising SHARE of sensitive touches specifically is rare and sharply
    # suspicious, unlike raw volume alone.
    baseline_ramp_sensitive_ratio_increase_threshold: float = field(
        default_factory=lambda: float(
            os.environ.get("BASELINE_RAMP_SENSITIVE_RATIO_INCREASE_THRESHOLD", "0.15")
        )
    )
    # Long-term anchor window (days) — deliberately much longer than
    # baseline_daily_volume_window_days (30) so a ramp patient enough to outlast the recent
    # rolling window still has an older, harder-to-poison reference point to be compared
    # against (see app.baselines.aggregation's long_term_daily_volume/
    # long_term_daily_sensitive_count fields).
    baseline_long_term_window_days: int = field(
        default_factory=lambda: int(os.environ.get("BASELINE_LONG_TERM_WINDOW_DAYS", "180"))
    )
    # Minimum days of long-term history OLDER than the current recent window before the
    # long-term anchor is trusted — this is what makes it poison-resistant: only history the
    # recent window has already rolled past counts toward this gate.
    baseline_min_days_for_long_term_anchor: int = field(
        default_factory=lambda: int(
            os.environ.get("BASELINE_MIN_DAYS_FOR_LONG_TERM_ANCHOR", "20")
        )
    )

    # Detection max-out Stage D — long-dwell / low-signal correlation (app.baselines.
    # aggregation.project_suspicious_pattern_score, app.detections.low_signal_accumulation).
    # Half-life (days) for the decayed per-actor "suspicious pattern" score — chosen after
    # numeric calibration (see the Stage D plan) so a genuine multi-category attacker
    # pacing every ~12 days clears the chronic threshold with room, while even a rare
    # (~60-day) benign co-occurrence stays far under it.
    low_signal_half_life_days: float = field(
        default_factory=lambda: float(os.environ.get("LOW_SIGNAL_HALF_LIFE_DAYS", "45.0"))
    )
    # Per-category point values for one batch. Each category is only counted when it is
    # structurally incapable of ALSO satisfying an existing detector's own firing condition
    # (see low_signal_accumulation's module docstring) — these are not "below threshold by
    # coincidence," they're a disjoint, deliberately-weak residue.
    low_signal_points_auth_fail: float = field(
        default_factory=lambda: float(os.environ.get("LOW_SIGNAL_POINTS_AUTH_FAIL", "3.0"))
    )
    low_signal_points_transfer: float = field(
        default_factory=lambda: float(os.environ.get("LOW_SIGNAL_POINTS_TRANSFER", "3.0"))
    )
    low_signal_points_sensitive: float = field(
        default_factory=lambda: float(os.environ.get("LOW_SIGNAL_POINTS_SENSITIVE", "5.0"))
    )
    low_signal_points_hour: float = field(
        default_factory=lambda: float(os.environ.get("LOW_SIGNAL_POINTS_HOUR", "2.0"))
    )
    # Cap on how much a single batch can add to the chronic score, even if every category
    # fires at once — bounds how fast one unusually noisy batch can move the needle.
    low_signal_batch_cap: float = field(
        default_factory=lambda: float(os.environ.get("LOW_SIGNAL_BATCH_CAP", "12.0"))
    )
    # Absolute ceiling on the persisted decayed score — prevents unbounded growth from a
    # pathological run of back-to-back multi-category batches.
    low_signal_score_cap: float = field(
        default_factory=lambda: float(os.environ.get("LOW_SIGNAL_SCORE_CAP", "100.0"))
    )
    # LOW_SIGNAL_PATTERN_ACCUMULATION fires once the projected decayed score crosses this.
    low_signal_chronic_threshold: float = field(
        default_factory=lambda: float(os.environ.get("LOW_SIGNAL_CHRONIC_THRESHOLD", "40.0"))
    )
    # A batch's auth_fail count counts as the weak "auth" category only up to this many —
    # strictly below brute_force's 5-event burst floor, so the same events can never trip
    # both.
    low_signal_auth_fail_ceiling: int = field(
        default_factory=lambda: int(os.environ.get("LOW_SIGNAL_AUTH_FAIL_CEILING", "4"))
    )
    # Minimum overall baseline event_count before an atypical hour counts as a weak "hour"
    # signal — without this gate, a brand-new baseline (every hour still atypical) would
    # flag constantly.
    low_signal_min_events_for_hour_check: int = field(
        default_factory=lambda: int(os.environ.get("LOW_SIGNAL_MIN_EVENTS_FOR_HOUR_CHECK", "20"))
    )

    # Early-warning sensor Stage 1 — per-actor Threat Level (app.threat_level.aggregation,
    # app.threat_level.hooks). A live, decayed 0-100 score fed by precursor signals from both
    # the email and events pipelines, deliberately faster-reacting than Stage D's 90-day
    # chronic horizon (see the Stage 1 plan for the half-life/chain-window calibration).
    threat_level_half_life_days: float = field(
        default_factory=lambda: float(os.environ.get("THREAT_LEVEL_HALF_LIFE_DAYS", "14.0"))
    )
    # Multiplier applied to a NEW signal's points when the actor already has a signal at an
    # EARLIER kill-chain stage within threat_level_chain_window_days — this is what makes a
    # forming chain (delivery -> access -> collection -> exfiltration) escalate faster than
    # either signal alone. Strictly forward-progressing: a repeat of the same or an earlier
    # stage never gets this bonus.
    threat_level_chain_multiplier: float = field(
        default_factory=lambda: float(os.environ.get("THREAT_LEVEL_CHAIN_MULTIPLIER", "1.8"))
    )
    threat_level_chain_window_days: int = field(
        default_factory=lambda: int(os.environ.get("THREAT_LEVEL_CHAIN_WINDOW_DAYS", "21"))
    )
    # Bounds recent_signals — same bounded-state discipline as every other per-actor JSON
    # field in this codebase.
    threat_level_signal_history_cap: int = field(
        default_factory=lambda: int(os.environ.get("THREAT_LEVEL_SIGNAL_HISTORY_CAP", "20"))
    )
    # How far back in score_history "trend" looks for its comparison point.
    threat_level_trend_window_days: int = field(
        default_factory=lambda: int(os.environ.get("THREAT_LEVEL_TREND_WINDOW_DAYS", "7"))
    )
    # Level bands — deliberately separate from Verdict's SAFE/SUSPICIOUS/MALICIOUS naming to
    # avoid confusing a watchlist tier with an actual case/incident verdict. Redefined in
    # early-warning sensor Stage 2 (app.threat_level.aggregation.compute_band): normal below
    # this floor, elevated at/above it, attack_forming additionally requires corroboration
    # (see early_warning_min_corroborating_stages below) — NOT a higher score, since "never
    # one signal" is enforced structurally, not by raising this bar. active_incident is a
    # separate DB-driven override (app.early_warning.hooks.has_active_incident), not a score
    # tier at all, so there's no threat_level_critical_at anymore.
    threat_level_elevated_at: float = field(
        default_factory=lambda: float(os.environ.get("THREAT_LEVEL_ELEVATED_AT", "25.0"))
    )
    # Early-warning sensor Stage 2 (app.threat_level.aggregation.compute_band,
    # app.early_warning). Minimum number of DISTINCT kill-chain stages represented among an
    # actor's recent_signals before attack_forming can fire — this is the structural
    # "never one signal" gate: any number of same-stage repeats, however high the resulting
    # score, stays "elevated" forever without it.
    early_warning_min_corroborating_stages: int = field(
        default_factory=lambda: int(os.environ.get("EARLY_WARNING_MIN_CORROBORATING_STAGES", "2"))
    )
    # How far back a real Incident for this actor still counts toward the active_incident
    # override.
    early_warning_incident_lookback_days: int = field(
        default_factory=lambda: int(os.environ.get("EARLY_WARNING_INCIDENT_LOOKBACK_DAYS", "30"))
    )
    # Base points per precursor signal type — see the Stage 1 plan's signal catalog for the
    # numeric calibration behind each value.
    threat_level_points_phishing_received_suspicious: float = field(
        default_factory=lambda: float(
            os.environ.get("THREAT_LEVEL_POINTS_PHISHING_RECEIVED_SUSPICIOUS", "10.0")
        )
    )
    threat_level_points_phishing_received_malicious: float = field(
        default_factory=lambda: float(
            os.environ.get("THREAT_LEVEL_POINTS_PHISHING_RECEIVED_MALICIOUS", "18.0")
        )
    )
    threat_level_points_simulation_clicked: float = field(
        default_factory=lambda: float(os.environ.get("THREAT_LEVEL_POINTS_SIMULATION_CLICKED", "12.0"))
    )
    threat_level_points_auth_anomaly: float = field(
        default_factory=lambda: float(os.environ.get("THREAT_LEVEL_POINTS_AUTH_ANOMALY", "8.0"))
    )
    threat_level_points_sensitive_access_cold_start: float = field(
        default_factory=lambda: float(
            os.environ.get("THREAT_LEVEL_POINTS_SENSITIVE_ACCESS_COLD_START", "10.0")
        )
    )
    # Damping factor applied to the REAL SENSITIVE_RESOURCE_FIRST_ACCESS finding's own points
    # when it fires (mature baseline) — the same signal meaning as the cold-start weak
    # version above, just observed later, so it shouldn't dominate the sensor on its own.
    threat_level_finding_weight: float = field(
        default_factory=lambda: float(os.environ.get("THREAT_LEVEL_FINDING_WEIGHT", "0.3"))
    )
    threat_level_points_small_transfer: float = field(
        default_factory=lambda: float(os.environ.get("THREAT_LEVEL_POINTS_SMALL_TRANSFER", "8.0"))
    )
    threat_level_points_accumulator_signal: float = field(
        default_factory=lambda: float(os.environ.get("THREAT_LEVEL_POINTS_ACCUMULATOR_SIGNAL", "15.0"))
    )
    # New-location auth-anomaly check (app.threat_level.hooks) — gated on the baseline having
    # at least this many events so a brand-new actor's very first login isn't flagged as
    # "new location" (everything is new for a cold-start baseline).
    threat_level_min_events_for_location_check: int = field(
        default_factory=lambda: int(os.environ.get("THREAT_LEVEL_MIN_EVENTS_FOR_LOCATION_CHECK", "10"))
    )

    # Continuous Control Monitoring (M7 Stage A). How far back evidence queries look when
    # computing per-control freshness and drift.
    monitoring_lookback_days: int = field(
        default_factory=lambda: int(os.environ.get("MONITORING_LOOKBACK_DAYS", "180"))
    )
    # A control is "operating" if its most recent evidence is within this many days,
    # unless overridden per-control (see control_monitor.CONTROL_INTERVAL_OVERRIDES_DAYS).
    monitoring_default_interval_days: int = field(
        default_factory=lambda: int(os.environ.get("MONITORING_DEFAULT_INTERVAL_DAYS", "14"))
    )
    # Multiplied against a control's expected interval to get the degraded/stale boundary.
    monitoring_stale_multiplier: float = field(
        default_factory=lambda: float(os.environ.get("MONITORING_STALE_MULTIPLIER", "3.0"))
    )
    # Window size (days) for the two adjacent SPF/DKIM/DMARC pass-rate comparison periods.
    monitoring_auth_window_days: int = field(
        default_factory=lambda: int(os.environ.get("MONITORING_AUTH_WINDOW_DAYS", "14"))
    )
    # Minimum cases required in BOTH windows before an auth-pass-rate-drop alert can fire —
    # guards against a handful of emails manufacturing a false drift signal.
    monitoring_auth_min_sample: int = field(
        default_factory=lambda: int(os.environ.get("MONITORING_AUTH_MIN_SAMPLE", "5"))
    )
    # Minimum pass-rate drop (fraction, e.g. 0.15 = 15 points) between windows to alert.
    monitoring_auth_drop_threshold: float = field(
        default_factory=lambda: float(os.environ.get("MONITORING_AUTH_DROP_THRESHOLD", "0.15"))
    )
    # How far back the "prior" framework-coverage snapshot is taken from, for comparison
    # against the current one.
    monitoring_coverage_comparison_days: int = field(
        default_factory=lambda: int(os.environ.get("MONITORING_COVERAGE_COMPARISON_DAYS", "30"))
    )
    # Minimum operating-coverage drop (fraction) between snapshots to alert.
    monitoring_coverage_drop_threshold: float = field(
        default_factory=lambda: float(os.environ.get("MONITORING_COVERAGE_DROP_THRESHOLD", "0.10"))
    )

    # Multi-channel detection (M7 Stage B). Display names considered protected against
    # impersonation by an external chat sender — comma-separated, empty by default (same
    # sensible-default-list pattern as exfil_allowlisted_destinations/autonomy exclusions).
    chat_protected_display_names: list[str] = field(
        default_factory=lambda: [
            n.strip()
            for n in os.environ.get("CHAT_PROTECTED_DISPLAY_NAMES", "").split(",")
            if n.strip()
        ]
    )
    # Live Slack/Teams ingestion is not implemented yet (see app.channels.slack_client /
    # teams_client) — these flags exist as the seam for when it is, off by default.
    enable_live_slack_ingestion: bool = field(
        default_factory=lambda: _env_bool("ENABLE_LIVE_SLACK_INGESTION", False)
    )
    enable_live_teams_ingestion: bool = field(
        default_factory=lambda: _env_bool("ENABLE_LIVE_TEAMS_INGESTION", False)
    )

    # Authentication (M8 Stage 2). No safe default for production — if JWT_SECRET_KEY isn't
    # set, a random value is generated per-process so local dev still works, but every
    # restart invalidates every existing session. Render MUST have this set explicitly.
    jwt_secret_key: str = field(
        default_factory=lambda: os.environ.get("JWT_SECRET_KEY") or secrets.token_urlsafe(64)
    )
    jwt_access_token_ttl_minutes: int = field(
        default_factory=lambda: int(os.environ.get("JWT_ACCESS_TOKEN_TTL_MINUTES", "15"))
    )
    jwt_refresh_token_ttl_days: int = field(
        default_factory=lambda: int(os.environ.get("JWT_REFRESH_TOKEN_TTL_DAYS", "7"))
    )

    # Account-level brute-force lockout (M8 Stage 5 security hardening) — complements the
    # per-IP AUTH_RATE_LIMIT in app.auth.rate_limit, since a password-spray attack rotates
    # IPs but keeps hitting the same account. Conservative defaults chosen specifically so a
    # real user who mistypes their password a couple of times is never affected: 5 consecutive
    # failures (not just any failures — a single success resets the counter) before a short,
    # self-clearing 15-minute lockout. See app.api.routes.auth::login.
    account_lockout_threshold: int = field(
        default_factory=lambda: int(os.environ.get("ACCOUNT_LOCKOUT_THRESHOLD", "5"))
    )
    account_lockout_duration_minutes: int = field(
        default_factory=lambda: int(os.environ.get("ACCOUNT_LOCKOUT_DURATION_MINUTES", "15"))
    )

    # Email forwarding intake (M8 Stage 3). No safe default for the signing key — an unset
    # value means the webhook hard-rejects everything (see app.api.routes.inbound) rather
    # than silently accepting unsigned requests. Get this from Mailgun's Sending -> Webhooks
    # page (a different value from the API key).
    #
    # TODO(deploy): the code path is fully built and tested, but inert in production until a
    # real domain is registered and pointed at Mailgun. Once you have one:
    #   1. Mailgun -> Sending -> Domains -> add a receiving subdomain (e.g. in.yourdomain.com),
    #      add the MX records it gives you at your DNS provider.
    #   2. Mailgun -> Receiving -> Routes -> create one route:
    #      match_recipient("^pilot-[a-z0-9]+@in\.yourdomain\.com$")
    #      -> forward("https://<backend>.onrender.com/api/inbound/email/mime")
    #   3. Set MAILGUN_WEBHOOK_SIGNING_KEY (Sending -> Webhooks) and INBOUND_EMAIL_DOMAIN on
    #      Render, redeploy. Full walkthrough: DEPLOYMENT.md section 8.
    mailgun_webhook_signing_key: str = field(
        default_factory=lambda: os.environ.get("MAILGUN_WEBHOOK_SIGNING_KEY", "")
    )
    # The domain forwarding addresses are shown as (pilot-<token>@<this>) — must match the
    # domain the Mailgun receiving route is actually configured on. See DEPLOYMENT.md.
    inbound_email_domain: str = field(
        default_factory=lambda: os.environ.get("INBOUND_EMAIL_DOMAIN", "in.aegis.example.com")
    )
    # Replay-attack defense in depth — Mailgun's own HMAC signature never expires on its own,
    # so a captured payload could otherwise be replayed indefinitely.
    inbound_email_signature_max_age_seconds: int = field(
        default_factory=lambda: int(os.environ.get("INBOUND_EMAIL_SIGNATURE_MAX_AGE_SECONDS", "900"))
    )
    # Per-account cap on inbound-forwarded emails per hour — a provider's webhook traffic all
    # comes from a small set of source IPs, so per-IP rate limiting (as used on /api/auth/*)
    # doesn't actually throttle per-tenant abuse here; this does.
    inbound_email_rate_limit_per_account_per_hour: int = field(
        default_factory=lambda: int(
            os.environ.get("INBOUND_EMAIL_RATE_LIMIT_PER_ACCOUNT_PER_HOUR", "30")
        )
    )

    # Real Microsoft Graph autonomous-response connector (M6 Stage 2). A single Azure AD app
    # registration shared across every account (multi-tenant; each customer's admin consents
    # it into their own tenant) — these two are the only Graph secrets that exist, and there's
    # exactly one of each, not one per account. Either unset means every account falls back to
    # MockConnector (see app.autonomy.connector_factory) — no real action ever fires
    # unconfigured. See DEPLOYMENT.md for the full Azure app registration walkthrough.
    microsoft_graph_client_id: str = field(
        default_factory=lambda: os.environ.get("MICROSOFT_GRAPH_CLIENT_ID", "")
    )
    microsoft_graph_client_secret: str = field(
        default_factory=lambda: os.environ.get("MICROSOFT_GRAPH_CLIENT_SECRET", "")
    )

    # ML classifier signal (M3). Off by default so the app and test suite stay fully offline
    # and deterministic unless explicitly opted in — same idiom as enable_llm_reasoning. Even
    # when on, app.ml.classifier degrades to (None, None) if the artifact files aren't present.
    enable_ml_classifier: bool = field(
        default_factory=lambda: _env_bool("ENABLE_ML_CLASSIFIER", False)
    )
    # Image OCR (2026-12-15). Off by default: when on, inline/attached images are OCR'd
    # (app.parsing.ocr) and the text joins what the indicator rules read, so an image-only scam
    # is read like a text one. Needs the optional `[ocr]` extra (pytesseract + Pillow) and the
    # tesseract binary; if either is missing OCR is skipped silently. Bounded per message.
    enable_image_ocr: bool = field(default_factory=lambda: _env_bool("ENABLE_IMAGE_OCR", False))
    image_ocr_max_images: int = field(
        default_factory=lambda: int(os.environ.get("IMAGE_OCR_MAX_IMAGES", "3"))
    )
    image_ocr_max_bytes: int = field(
        default_factory=lambda: int(os.environ.get("IMAGE_OCR_MAX_BYTES", str(5 * 1024 * 1024)))
    )
    image_ocr_timeout_seconds: float = field(
        default_factory=lambda: float(os.environ.get("IMAGE_OCR_TIMEOUT_SECONDS", "10"))
    )
    # Empty string means "use the default backend/app/ml/artifacts/ location" (see
    # app.ml.classifier) — only needs overriding for a non-standard deployment layout.
    ml_artifacts_dir: str = field(default_factory=lambda: os.environ.get("ML_ARTIFACTS_DIR", ""))

    # Authorized phishing-simulation campaigns (M9 Stage 1). Off by default — same idiom as
    # every other optional feature. Even when on, app.simulation.mailgun_sender degrades to a
    # dry run (no real email sent) unless mailgun_api_key AND simulation_sending_domain are
    # both set, so a campaign can never accidentally email real employees from an
    # unconfigured deployment.
    enable_phishing_simulation: bool = field(
        default_factory=lambda: _env_bool("ENABLE_PHISHING_SIMULATION", False)
    )
    mailgun_api_key: str = field(default_factory=lambda: os.environ.get("MAILGUN_API_KEY", ""))
    mailgun_api_base_url: str = field(
        default_factory=lambda: os.environ.get("MAILGUN_API_BASE_URL", "https://api.mailgun.net/v3")
    )
    mailgun_send_timeout_seconds: float = field(
        default_factory=lambda: float(os.environ.get("MAILGUN_SEND_TIMEOUT_SECONDS", "15"))
    )
    # A domain Cordon itself owns and has registered in Mailgun — simulation email is always
    # sent from here, NEVER from the customer's own domain (that would be spoofing the
    # customer's real senders, not simulating a third-party attacker). Empty means every send
    # degrades to dry-run — see app.simulation.mailgun_sender.
    simulation_sending_domain: str = field(
        default_factory=lambda: os.environ.get("SIMULATION_SENDING_DOMAIN", "")
    )
    # Public base URL recipients' browsers hit for GET /api/sim/track/{token}. Required (checked
    # at send time, not import time) for any non-dry-run send — a misconfigured/blank value
    # would otherwise email a real employee a broken or wrong link.
    simulation_tracking_base_url: str = field(
        default_factory=lambda: os.environ.get("SIMULATION_TRACKING_BASE_URL", "")
    )
    # DNS-over-HTTPS resolver used to check a domain-verification TXT record (see
    # app.simulation.dns_check) — httpx-based like every other network call in this codebase,
    # so it's respx-mockable in tests rather than needing a raw-socket DNS library.
    simulation_dns_over_https_url: str = field(
        default_factory=lambda: os.environ.get(
            "SIMULATION_DNS_OVER_HTTPS_URL", "https://cloudflare-dns.com/dns-query"
        )
    )

    # Human-risk scoring (M9 Stage 2) — how soon after a simulation email was sent a "report
    # this email" click still counts as a fast, high-value catch. See app.human_risk.scoring.
    human_risk_fast_report_window_minutes: int = field(
        default_factory=lambda: int(os.environ.get("HUMAN_RISK_FAST_REPORT_WINDOW_MINUTES", "60"))
    )

    # Agentic investigation layer (M10 Stage 1) — how far back app.investigation.gather looks
    # for correlated cases/incidents/events for the actor(s) involved in a flagged case or
    # incident. Same 30-day default as early_warning_incident_lookback_days, for the same
    # reason: long enough to catch a slow-forming pattern, short enough to stay a relevant
    # snapshot rather than an account's entire history.
    investigation_lookback_days: int = field(
        default_factory=lambda: int(os.environ.get("INVESTIGATION_LOOKBACK_DAYS", "30"))
    )
    # Hard caps on how many related cases/incidents/events/findings an investigation embeds —
    # same bounded-state discipline as every other per-actor JSON field in this codebase
    # (e.g. ActorThreatLevel.recent_signals). Keeps one investigation's payload (and the LLM
    # prompt built from it) a fixed, small size regardless of how much correlated history an
    # actor has.
    investigation_max_related_cases: int = field(
        default_factory=lambda: int(os.environ.get("INVESTIGATION_MAX_RELATED_CASES", "10"))
    )
    investigation_max_related_incidents: int = field(
        default_factory=lambda: int(os.environ.get("INVESTIGATION_MAX_RELATED_INCIDENTS", "10"))
    )
    investigation_max_timeline_events: int = field(
        default_factory=lambda: int(os.environ.get("INVESTIGATION_MAX_TIMELINE_EVENTS", "25"))
    )
    # Verdicts at or above which Case/Incident creation automatically triggers an
    # investigation (see app.investigation.hooks.maybe_investigate). On-demand investigation
    # via the "Investigate" action is unaffected by this — a human can always request one
    # regardless of verdict.
    investigation_auto_trigger_verdicts: tuple[str, ...] = ("suspicious", "malicious")
    # Investigation agent (M10 Stage 2, app.investigation.agent): hard bounds on the LLM's
    # tool-use loop. Deterministic stop conditions; hitting any of them forces a final
    # submit, and a failed submit falls back to the rules-only report. Cost stays bounded and
    # a runaway loop is structurally impossible.
    investigation_agent_max_tool_calls: int = field(
        default_factory=lambda: int(os.environ.get("INVESTIGATION_AGENT_MAX_TOOL_CALLS", "6"))
    )
    investigation_agent_max_tokens: int = field(
        default_factory=lambda: int(os.environ.get("INVESTIGATION_AGENT_MAX_TOKENS", "6000"))
    )
    investigation_agent_timeout_seconds: float = field(
        default_factory=lambda: float(os.environ.get("INVESTIGATION_AGENT_TIMEOUT_SECONDS", "30"))
    )
    # D6 multi-agent orchestration (app.orchestration): hard caps. Every one is checked
    # deterministically and degrades to the rules synthesis (never an error). The LLM call is
    # skipped BEFORE it is made when the projected tokens or cost exceed the cap: the
    # projection is a char-based input estimate plus the full output allowance, priced with the
    # per-million-token rates below (set them to your model's list price).
    orchestrator_max_rounds: int = field(
        default_factory=lambda: int(os.environ.get("ORCHESTRATOR_MAX_ROUNDS", "2"))
    )
    orchestrator_max_agent_steps: int = field(
        default_factory=lambda: int(os.environ.get("ORCHESTRATOR_MAX_AGENT_STEPS", "12"))
    )
    orchestrator_max_llm_calls: int = field(
        default_factory=lambda: int(os.environ.get("ORCHESTRATOR_MAX_LLM_CALLS", "1"))
    )
    orchestrator_max_tokens: int = field(
        default_factory=lambda: int(os.environ.get("ORCHESTRATOR_MAX_TOKENS", "3000"))
    )
    orchestrator_max_cost_usd: float = field(
        default_factory=lambda: float(os.environ.get("ORCHESTRATOR_MAX_COST_USD", "0.01"))
    )
    orchestrator_deadline_seconds: float = field(
        default_factory=lambda: float(os.environ.get("ORCHESTRATOR_DEADLINE_SECONDS", "15"))
    )
    llm_price_input_per_mtok_usd: float = field(
        default_factory=lambda: float(os.environ.get("LLM_PRICE_INPUT_PER_MTOK_USD", "1.0"))
    )
    llm_price_output_per_mtok_usd: float = field(
        default_factory=lambda: float(os.environ.get("LLM_PRICE_OUTPUT_PER_MTOK_USD", "5.0"))
    )
    # A "wave": at least this many cases (including the one under investigation) linked by
    # campaign signature, link domain or sending IP within the window, across 2+ recipients.
    investigation_wave_min_cases: int = field(
        default_factory=lambda: int(os.environ.get("INVESTIGATION_WAVE_MIN_CASES", "3"))
    )
    investigation_wave_window_days: int = field(
        default_factory=lambda: int(os.environ.get("INVESTIGATION_WAVE_WINDOW_DAYS", "7"))
    )
    # D7 live auto-quarantine (app.remediation_d7). The first rung that writes to a real
    # mailbox: the Gmail add-on moves ONE message to a label when the backend issues a signed
    # directive for it. Off unless BOTH are set:
    #   D7_DIRECTIVE_SECRET   HMAC key for directives. Unset -> no directive is ever issued.
    #   D7_ALLOWED_MAILBOXES  comma-separated Gmail addresses. gmail.modify is a RESTRICTED
    #                         scope: only the owner's own unverified test deployment may use
    #                         it. Any other mailbox needs Google's CASA assessment and app
    #                         verification first, so it stays out of this list until then.
    d7_directive_secret: str = field(default_factory=lambda: os.environ.get("D7_DIRECTIVE_SECRET", ""))
    d7_allowed_mailboxes: list[str] = field(
        default_factory=lambda: [
            m.strip().lower() for m in os.environ.get("D7_ALLOWED_MAILBOXES", "").split(",") if m.strip()
        ]
    )
    d7_default_score_floor: int = field(
        default_factory=lambda: int(os.environ.get("D7_DEFAULT_SCORE_FLOOR", "95"))
    )
    d7_default_max_moves_per_hour: int = field(
        default_factory=lambda: int(os.environ.get("D7_DEFAULT_MAX_MOVES_PER_HOUR", "5"))
    )
    d7_move_directive_ttl_seconds: int = field(
        default_factory=lambda: int(os.environ.get("D7_MOVE_DIRECTIVE_TTL_SECONDS", "600"))
    )
    d7_undo_directive_ttl_seconds: int = field(
        default_factory=lambda: int(os.environ.get("D7_UNDO_DIRECTIVE_TTL_SECONDS", "86400"))
    )
    d7_calibration_max_age_days: int = field(
        default_factory=lambda: int(os.environ.get("D7_CALIBRATION_MAX_AGE_DAYS", "7"))
    )
    d7_quarantine_label: str = field(
        default_factory=lambda: os.environ.get("D7_QUARANTINE_LABEL", "Cordon Quarantine")
    )

    # Link defang + interstitial. Every JSON response is defanged (app.core.defang); a link a
    # person may need to reach goes through GET /r/{token}, a warning page on this backend that
    # needs an explicit "I understand, continue" click (a POST) before it redirects. This is the
    # absolute base for those links (the add-on and notice emails need a full URL).
    public_api_base_url: str = field(
        default_factory=lambda: os.environ.get(
            "PUBLIC_API_BASE_URL", "https://aegis-backend-zbcr.onrender.com"
        ).rstrip("/")
    )
    link_token_ttl_days: int = field(default_factory=lambda: int(os.environ.get("LINK_TOKEN_TTL_DAYS", "30")))

    # Detonation (app.detonation). URLs from Suspicious/Malicious cases go to hosted scanners
    # (urlscan.io, VirusTotal): scanning runs on the provider's infrastructure, never here.
    # Attachments get a VirusTotal hash lookup (files are never uploaded) and static analysis in
    # an isolated, network-less, resource-limited subprocess (app.detonation.static_worker):
    # nothing is executed. All off by default; a flag that's on without its key is skipped.
    # Findings are additive only (a clean scan never lowers a score) and capped; the D7 gate
    # ignores them. Analysis itself still makes no outbound call: indicators read only cached
    # results, and scanner calls run in background jobs after the case is saved.
    # Note: VirusTotal's free public API isn't licensed for commercial products.
    enable_urlscan: bool = field(default_factory=lambda: _env_bool("ENABLE_URLSCAN", False))
    urlscan_api_key: str = field(default_factory=lambda: os.environ.get("URLSCAN_API_KEY", ""))
    # public | unlisted | private. unlisted: not in urlscan's public feed, still visible to
    # urlscan's vetted researchers. Submitted URLs can carry tokens or personal data.
    urlscan_visibility: str = field(default_factory=lambda: os.environ.get("URLSCAN_VISIBILITY", "unlisted"))
    urlscan_daily_budget: int = field(default_factory=lambda: int(os.environ.get("URLSCAN_DAILY_BUDGET", "50")))
    enable_virustotal: bool = field(default_factory=lambda: _env_bool("ENABLE_VIRUSTOTAL", False))
    virustotal_api_key: str = field(default_factory=lambda: os.environ.get("VIRUSTOTAL_API_KEY", ""))
    # Off: only look up URLs VirusTotal already knows. On: submit unknown URLs (VT shares
    # submissions with its community).
    vt_submit_urls: bool = field(default_factory=lambda: _env_bool("VT_SUBMIT_URLS", False))
    vt_daily_budget: int = field(default_factory=lambda: int(os.environ.get("VT_DAILY_BUDGET", "300")))
    vt_per_minute_budget: int = field(default_factory=lambda: int(os.environ.get("VT_PER_MINUTE_BUDGET", "4")))
    enable_static_attachment_sandbox: bool = field(
        default_factory=lambda: _env_bool("ENABLE_STATIC_ATTACHMENT_SANDBOX", False)
    )
    # Log and record what would be submitted; make no network call.
    detonation_dry_run: bool = field(default_factory=lambda: _env_bool("DETONATION_DRY_RUN", False))
    detonation_max_urls_per_case: int = field(
        default_factory=lambda: int(os.environ.get("DETONATION_MAX_URLS_PER_CASE", "5"))
    )
    detonation_cache_ttl_hours: int = field(
        default_factory=lambda: int(os.environ.get("DETONATION_CACHE_TTL_HOURS", "168"))
    )
    detonation_error_ttl_minutes: int = field(
        default_factory=lambda: int(os.environ.get("DETONATION_ERROR_TTL_MINUTES", "60"))
    )
    detonation_poll_seconds: int = field(default_factory=lambda: int(os.environ.get("DETONATION_POLL_SECONDS", "90")))
    detonation_storage_dir: str = field(
        default_factory=lambda: os.environ.get("DETONATION_STORAGE_DIR", "./data/detonation")
    )

    # Deception layer (app.deception): canaries (trip URLs, fake credentials, decoy documents)
    # and honeytoken addresses. Cordon only records interaction with its own tokens; it never
    # contacts or acts against whoever tripped one. The public trip endpoint GET /v1/canary/{token}
    # answers every request identically (a 1x1 GIF), is rate-limited per IP, and stores at most
    # CANARY_MAX_TRIPS_PER_HOUR trips per canary (trip_count still counts every hit).
    canary_trip_rate_limit: str = field(default_factory=lambda: os.environ.get("CANARY_TRIP_RATE_LIMIT", "30/minute"))
    canary_max_trips_per_hour: int = field(
        default_factory=lambda: int(os.environ.get("CANARY_MAX_TRIPS_PER_HOUR", "100"))
    )
    # At most one alert email per canary per this many minutes (every trip is still recorded).
    canary_alert_email_minutes: int = field(
        default_factory=lambda: int(os.environ.get("CANARY_ALERT_EMAIL_MINUTES", "15"))
    )
    # Alert email goes to the account's active admins via Mailgun, from alerts@<this domain>
    # (default: SIMULATION_SENDING_DOMAIN). Unset (or no MAILGUN_API_KEY) → logged, not sent.
    alert_sending_domain: str = field(
        default_factory=lambda: os.environ.get("ALERT_SENDING_DOMAIN", "")
        or os.environ.get("SIMULATION_SENDING_DOMAIN", "")
    )
    # Where alert emails point people (the web app).
    app_base_url: str = field(
        default_factory=lambda: os.environ.get("APP_BASE_URL", "https://app.cordoncybersec.us").rstrip("/")
    )

    # Takedown reporting (app.takedown): when a case is confirmed malicious at high confidence,
    # report its phishing URLs to the bodies that take them down. Reporting only: Cordon never
    # scans, probes or contacts attacker infrastructure (RDAP lookups go to the registry and
    # registrar). DRY RUN BY DEFAULT: every report records exactly what would be sent and nothing
    # leaves Cordon until TAKEDOWN_DRY_RUN=false AND the reporter's own flag and key are set.
    # A false abuse report against a legitimate domain is expensive to walk back: keep dry-run on
    # until the log shows only genuine phish, then enable PhishTank/Web Risk before registrar mail.
    takedown_enabled: bool = field(default_factory=lambda: _env_bool("TAKEDOWN_ENABLED", True))
    takedown_dry_run: bool = field(default_factory=lambda: _env_bool("TAKEDOWN_DRY_RUN", True))
    # Global kill switch: nothing is queued or sent while on.
    takedown_kill_switch: bool = field(default_factory=lambda: _env_bool("TAKEDOWN_KILL_SWITCH", False))
    takedown_enable_phishtank: bool = field(default_factory=lambda: _env_bool("TAKEDOWN_ENABLE_PHISHTANK", False))
    takedown_enable_google_webrisk: bool = field(
        default_factory=lambda: _env_bool("TAKEDOWN_ENABLE_GOOGLE_WEBRISK", False)
    )
    takedown_enable_apwg: bool = field(default_factory=lambda: _env_bool("TAKEDOWN_ENABLE_APWG", False))
    takedown_enable_registrar: bool = field(default_factory=lambda: _env_bool("TAKEDOWN_ENABLE_REGISTRAR", False))
    # PhishTank has no submission API; each PhishTank account has a personal phish-reporting
    # address (My Account page) that accepts reports by email.
    phishtank_report_address: str = field(default_factory=lambda: os.environ.get("PHISHTANK_REPORT_ADDRESS", ""))
    # Google Web Risk Submission API (access is granted by Google; there is no open Safe Browsing
    # report API). A service account's JSON key, inline.
    google_webrisk_project_id: str = field(default_factory=lambda: os.environ.get("GOOGLE_WEBRISK_PROJECT_ID", ""))
    google_webrisk_credentials_json: str = field(
        default_factory=lambda: os.environ.get("GOOGLE_WEBRISK_CREDENTIALS_JSON", "")
    )
    takedown_apwg_address: str = field(
        default_factory=lambda: os.environ.get("TAKEDOWN_APWG_ADDRESS", "reportphishing@apwg.org")
    )
    # Email reports (APWG, PhishTank, registrar) are sent via Mailgun from this address, with
    # replies to TAKEDOWN_REPLY_TO. Both required for the email reporters; the sending domain
    # must be one Cordon has in Mailgun.
    takedown_from_address: str = field(default_factory=lambda: os.environ.get("TAKEDOWN_FROM_ADDRESS", ""))
    takedown_reply_to: str = field(default_factory=lambda: os.environ.get("TAKEDOWN_REPLY_TO", ""))
    # Reports wait this long before sending: detonation can finish and an admin can cancel.
    takedown_hold_minutes: int = field(default_factory=lambda: int(os.environ.get("TAKEDOWN_HOLD_MINUTES", "30")))
    takedown_cooldown_days: int = field(default_factory=lambda: int(os.environ.get("TAKEDOWN_COOLDOWN_DAYS", "7")))
    takedown_max_per_domain_per_day: int = field(
        default_factory=lambda: int(os.environ.get("TAKEDOWN_MAX_PER_DOMAIN_PER_DAY", "3"))
    )
    takedown_max_per_reporter_per_hour: int = field(
        default_factory=lambda: int(os.environ.get("TAKEDOWN_MAX_PER_REPORTER_PER_HOUR", "10"))
    )
    takedown_max_urls_per_case: int = field(
        default_factory=lambda: int(os.environ.get("TAKEDOWN_MAX_URLS_PER_CASE", "3"))
    )
    # Registrar abuse only for look-alike domains or domains registered within this many days
    # (an older domain is more likely a compromised legitimate site).
    takedown_registrar_max_domain_age_days: int = field(
        default_factory=lambda: int(os.environ.get("TAKEDOWN_REGISTRAR_MAX_DOMAIN_AGE_DAYS", "90"))
    )
    rdap_timeout_seconds: float = field(default_factory=lambda: float(os.environ.get("RDAP_TIMEOUT_SECONDS", "10")))


settings = Settings()
