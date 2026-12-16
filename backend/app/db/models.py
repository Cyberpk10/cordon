"""SQLAlchemy ORM models."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy import false as sa_false
from sqlalchemy import true as sa_true
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base

_JSONVariant = JSON().with_variant(JSONB(), "postgresql")


class Account(Base):
    """An organization/tenant (M8 Stage 2) — every User belongs to exactly one Account, and
    all other data (cases, incidents, events, labels, autonomy policy/actions, ...) is
    scoped to one via an `account_id` FK. Replaces the earlier stub tenant_id string
    (M6 Stage 1) with a real row."""

    __tablename__ = "accounts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String, nullable=False)
    # Opaque per-account slug used in the inbound-email forwarding address
    # (pilot-<inbound_token>@<settings.inbound_email_domain>, M8 Stage 3) — deliberately not
    # the account's own id, so the address typed into mail clients/tickets/screenshots never
    # exposes the real internal identifier. See app.auth.security.generate_inbound_token.
    inbound_token: Mapped[str] = mapped_column(String, nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class User(Base):
    """A login identity belonging to exactly one Account (M8 Stage 2). `email` is globally
    unique — login is by email alone, then the account is resolved from the user, not the
    other way around. `role` ("admin" | "analyst") gates privileged actions — see
    app.auth.dependencies.require_admin."""

    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    email: Mapped[str] = mapped_column(String, nullable=False, unique=True)
    password_hash: Mapped[str] = mapped_column(String, nullable=False)
    role: Mapped[str] = mapped_column(String, nullable=False, default="analyst")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Account-level brute-force lockout (complements the per-IP rate limit in
    # app.auth.rate_limit, since a password-spray attack rotates IPs but keeps hitting the
    # same account) — see app.api.routes.auth::login. Self-clearing: `locked_until` is just a
    # timestamp, so the lockout lifts on its own once it's in the past, no cleanup job needed.
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RefreshToken(Base):
    """A hashed, revocable refresh token (M8 Stage 2) — the raw token is only ever seen by
    the client; only its hash is stored, same principle as password storage. Rotates on
    every use (`replaced_by_id` chains the rotation); presenting an already-rotated token
    is a strong signal of theft and revokes the whole chain (see app.auth.security)."""

    __tablename__ = "refresh_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String, nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    replaced_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("refresh_tokens.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class ApiKey(Base):
    """A per-account API key for programmatic callers (the Gmail add-on, scripts) hitting the
    /v1 endpoints. Same storage principle as RefreshToken: the raw key is shown to the user
    exactly once at creation and only its SHA-256 hash is persisted (a high-entropy random
    value, so a fast hash for O(1) lookup is correct, not a password KDF). `prefix` is the
    first few characters, kept so the user can tell keys apart in a list without the secret.

    A key acts as the user who minted it (`user_id`): requests are scoped to that user's
    account, and the key stops working the moment that user is deactivated or the key is
    revoked, checked on every request, never cached."""

    __tablename__ = "api_keys"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String, nullable=False)
    prefix: Mapped[str] = mapped_column(String, nullable=False)
    key_hash: Mapped[str] = mapped_column(String, nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PasswordResetToken(Base):
    """A hashed, single-use, expiring password-reset token (M8 Stage 2). Email delivery is
    stubbed for this stage — the raw token/link is returned directly in the API response
    (see app.api.routes.auth) rather than actually emailed."""

    __tablename__ = "password_reset_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String, nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class Invite(Base):
    """A pending teammate invite (M8 Stage 2) — same stubbed-email-delivery note as
    PasswordResetToken. Accepting one (POST /api/auth/invite/accept) creates the User row
    under `account_id` with `role`."""

    __tablename__ = "invites"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    email: Mapped[str] = mapped_column(String, nullable=False)
    role: Mapped[str] = mapped_column(String, nullable=False, default="analyst")
    token_hash: Mapped[str] = mapped_column(String, nullable=False, unique=True)
    invited_by_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class AuditLogEntry(Base):
    """Append-only audit trail of logins and privileged actions (M8 Stage 2) — a distinct
    concept from AuditReport/Audit Mode above (detection-control coverage evidence, not
    "who did what to this account"). `account_id`/`user_id` are nullable since a failed
    login may not resolve either."""

    __tablename__ = "audit_log_entries"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=True
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String, nullable=False)
    detail: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class Case(Base):
    """A persisted analysis result. The raw email itself is never stored here — only
    `raw_email_path`, a pointer to a file on disk that is subject to a retention window
    (see app.storage.raw_email_store)."""

    __tablename__ = "cases"
    __table_args__ = (
        Index("ix_cases_account_content_hash", "account_id", "content_hash"),
        # Supports app.sender_history.loader's bounded per-account, per-window scan over
        # from_addr/created_at (M8 Stage 3a) — the index above doesn't help a created_at
        # range query since content_hash isn't part of it.
        Index("ix_cases_account_created_at", "account_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    filename: Mapped[str] = mapped_column(String, nullable=False)
    # "email" | "slack" | "teams" (app.channels.message.Channel) — M7 Stage B. Defaults to
    # "email" so every pre-existing row and the email analyze path are unaffected.
    channel: Mapped[str] = mapped_column(String, nullable=False, default="email", server_default="email")
    verdict: Mapped[str] = mapped_column(String, nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    from_addr: Mapped[str | None] = mapped_column(String, nullable=True)
    subject: Mapped[str | None] = mapped_column(String, nullable=True)
    # Recipient addresses (ParsedEmail.to_addresses) — needed for per-recipient targeting
    # (M4 Stage 3). Not persisted before this stage.
    to_addresses: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    indicators: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    framework_mappings: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    analyst_narrative: Mapped[str | None] = mapped_column(Text, nullable=True)
    analyst_model: Mapped[str | None] = mapped_column(String, nullable=True)
    # Bounded, additive-only LLM intent signal (app.reasoning.llm_analyst,
    # app.scoring.risk_engine.LLM_INTENT_MAX_CONTRIBUTION_POINTS) — mirrors analyst_narrative/
    # analyst_model: all four nullable, populated together only when ENABLE_LLM_REASONING was
    # on and the model's response passed strict schema validation. llm_intent_risk is the
    # actual number of points (0 to the cap) folded into `score` above, not a raw/unclamped
    # model output.
    llm_intent_category: Mapped[str | None] = mapped_column(String, nullable=True)
    llm_intent_risk: Mapped[int | None] = mapped_column(Integer, nullable=True)
    llm_intent_confidence: Mapped[str | None] = mapped_column(String, nullable=True)
    llm_intent_reasons: Mapped[list | None] = mapped_column(_JSONVariant, nullable=True)
    # M3 — optional ML classifier signal, mirrors analyst_narrative/analyst_model: nullable,
    # populated only when ENABLE_ML_CLASSIFIER was on and inference succeeded for this case.
    ml_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    ml_model_version: Mapped[str | None] = mapped_column(String, nullable=True)
    raw_email_path: Mapped[str | None] = mapped_column(String, nullable=True)
    # sha256 hex of the final (post-unwrap) raw email bytes — only ever set by the inbound
    # webhook (M8 Stage 3), used to dedupe a provider retry or a duplicate forward against
    # the same account. Null for every other intake path (manual upload, chat messages).
    content_hash: Mapped[str | None] = mapped_column(String, nullable=True)
    # Display-only sending/originating IP + country + threat-intel labels
    # (app.models.schemas.SenderIpInfo), captured at analysis time so it survives the raw-email
    # retention purge. Header metadata only, no body content. Null for chat cases, for email
    # with no IP-bearing headers, and for cases analyzed before this column existed.
    sender_ip_info: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    # Account-takeover detection (app.indicators.account_takeover): the structured finding
    # ({kind, explanation, anomalies, intents}) when it fired, and the sender-baseline summary
    # the detector compared against. Kept on the Case so both survive raw-email purge. Null
    # for chat cases and for cases analyzed before this existed.
    account_takeover: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    sender_baseline: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    # Links, sending IP/provider and campaign signature (app.investigation.artifacts), what the
    # investigation tools correlate related cases on. Null on Cases saved before it existed.
    artifacts: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    # Triage state (D5). Set by people, or by the autonomy engine's reversible L1/L2 actions
    # (app.autonomy.cordon_actions), whose audit rows record the prior value for undo.
    # "new" | "triaged" | "escalated" | "resolved"; priority "low" | "medium" | "high" | "critical".
    status: Mapped[str] = mapped_column(String, nullable=False, default="new", server_default="new")
    priority: Mapped[str | None] = mapped_column(String, nullable=True)
    engine_tags: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    campaign_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("case_campaigns.id", ondelete="SET NULL"), nullable=True
    )
    # Points from detonation findings (app.indicators.detonation) folded into `score`, capped at
    # risk_engine.DETONATION_MAX_CONTRIBUTION_POINTS. Additive only; the D7 gate subtracts it, the
    # same way it subtracts llm_intent_risk, so a third-party scanner verdict never moves mail.
    detonation_points: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    # "insufficient" (too little content to assess) or "image_not_read" (the message is an
    # image and OCR is off), set only when the verdict is Safe: a low-confidence clean, shown
    # as such instead of a confident Safe. None otherwise. app.analysis.content.
    content_assessment: Mapped[str | None] = mapped_column(String, nullable=True)

    labels: Mapped[list["Label"]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )


class Label(Base):
    """An analyst's verdict on a case OR an incident (M5 Stage 1 — exactly one of
    case_id/incident_id is set, enforced by a CHECK constraint). Rows are append-only —
    relabeling inserts a new row rather than updating the old one, so the full labeling
    history is preserved."""

    __tablename__ = "labels"
    __table_args__ = (
        CheckConstraint(
            "(case_id IS NOT NULL) != (incident_id IS NOT NULL)",
            name="ck_labels_exactly_one_parent",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="CASCADE"), nullable=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True
    )
    analyst_verdict: Mapped[str] = mapped_column(String, nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    labeled_by: Mapped[str] = mapped_column(String, nullable=False)
    # Python-side default (not server_default=func.now()): SQLite's CURRENT_TIMESTAMP only
    # has 1-second resolution, and relabeling the same case in quick succession needs
    # unambiguous ordering to determine the "latest" label.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    case: Mapped[Case | None] = relationship(back_populates="labels")
    incident: Mapped["Incident | None"] = relationship(back_populates="labels")


class AuditReport(Base):
    """Metadata + file pointers for a generated Audit Mode evidence pack. The PDF/JSON
    files themselves live on disk (see app.storage.audit_report_store) — this row is what
    makes a generated pack listable and re-downloadable later."""

    __tablename__ = "audit_reports"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    framework_key: Mapped[str] = mapped_column(String, nullable=False)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    total_controls: Mapped[int] = mapped_column(Integer, nullable=False)
    operating_controls: Mapped[int] = mapped_column(Integer, nullable=False)
    total_supporting_cases: Mapped[int] = mapped_column(Integer, nullable=False)
    pdf_path: Mapped[str] = mapped_column(String, nullable=False)
    json_path: Mapped[str] = mapped_column(String, nullable=False)


class SecurityComplianceReport(Base):
    """Metadata + file pointers for a generated Security & Compliance Report (M11 Stage 1) —
    the board/auditor-ready artifact extension of Audit Mode (AuditReport above), aggregating
    across all frameworks plus threat/human-risk/exposure metrics rather than one framework's
    control table. Same storage pattern: the PDF/JSON files live on disk (see
    app.storage.audit_report_store, reused as-is), this row makes a generated report listable
    and re-downloadable, and the summary fields here are a snapshot of the key numbers at
    generation time for fast list rendering without re-reading the JSON file."""

    __tablename__ = "security_compliance_reports"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    emails_analyzed: Mapped[int] = mapped_column(Integer, nullable=False)
    threats_detected: Mapped[int] = mapped_column(Integer, nullable=False)
    threats_contained: Mapped[int] = mapped_column(Integer, nullable=False)
    exposure_avoided_usd: Mapped[float] = mapped_column(Float, nullable=False)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    # "llm" | "deterministic" — see app.reports.executive_summary.
    executive_summary_source: Mapped[str] = mapped_column(String, nullable=False)
    pdf_path: Mapped[str] = mapped_column(String, nullable=False)
    json_path: Mapped[str] = mapped_column(String, nullable=False)


class RemediationAction(Base):
    """An operator's approval/completion of a recommended playbook step, for a case OR an
    incident (M5 Stage 1 — exactly one of case_id/incident_id is set, enforced by a CHECK
    constraint). Rows are append-only — same audit-trail pattern as Label: re-acting on a
    step inserts a new row rather than overwriting the previous one, so the full action
    history is preserved. Aegis never executes the step itself; this only records that a
    human did.
    """

    __tablename__ = "remediation_actions"
    __table_args__ = (
        CheckConstraint(
            "(case_id IS NOT NULL) != (incident_id IS NOT NULL)",
            name="ck_remediation_actions_exactly_one_parent",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="CASCADE"), nullable=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True
    )
    step_id: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)  # "approved" | "done"
    actor: Mapped[str] = mapped_column(String, nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Python-side default, same reasoning as Label.created_at: SQLite's CURRENT_TIMESTAMP
    # only has 1-second resolution, and a step can be approved then marked done in quick
    # succession.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


class TrainingRecommendation(Base):
    """Current micro-training recommendation for a repeatedly-targeted recipient — one
    row per recipient (upserted as GET /api/targets recomputes), not an append-only log.
    No LMS integration; this is just the stored recommendation for one to plug in later.
    """

    __tablename__ = "training_recommendations"
    __table_args__ = (
        UniqueConstraint("account_id", "recipient", name="uq_training_recommendations_account_recipient"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    recipient: Mapped[str] = mapped_column(String, nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False)
    top_indicator_id: Mapped[str] = mapped_column(String, nullable=False)
    top_indicator_title: Mapped[str] = mapped_column(String, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    first_flagged_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class Incident(Base):
    """A persisted intrusion/data-exfiltration detection result (M5 Stage 1) —
    structurally parallel to Case (verdict/score/findings/framework_mappings) but for
    activity-event telemetry instead of email. Unlike Case, a row is only created when
    the fused verdict for an actor's event window is non-safe — see
    app.api.routes.events.ingest_events; there is no "safe incident" row, since events
    are continuous telemetry rather than one-artifact-per-analysis."""

    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    title: Mapped[str] = mapped_column(String, nullable=False)
    actor: Mapped[str] = mapped_column(String, nullable=False)
    verdict: Mapped[str] = mapped_column(String, nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    detection_types: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    findings: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    framework_mappings: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Populated only for a merged multi-actor incident (Stage 1 cross-actor correlation:
    # coordinated-campaign merge or cross-actor password-spray) — sorted, deduplicated actor
    # names. None/unused for every ordinary single-actor incident.
    related_actors: Mapped[list[str] | None] = mapped_column(_JSONVariant, nullable=True)

    events: Mapped[list["Event"]] = relationship(back_populates="incident")
    labels: Mapped[list["Label"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class Event(Base):
    """A normalized, source-agnostic activity-log event (login, file access, data
    transfer, privilege change, etc.) ingested via POST /api/events. `raw` preserves the
    untouched source payload. `incident_id` is populated post-hoc, only on whichever
    events ended up cited as evidence for a detection finding — most events are never
    linked to an incident."""

    __tablename__ = "events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # The event's own time (not ingestion time) — all detection windowing is computed
    # from this, never wall-clock, so replaying historical/fixture data is deterministic.
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor: Mapped[str] = mapped_column(String, nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String, nullable=True)
    geo: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    action: Mapped[str] = mapped_column(String, nullable=False)
    target: Mapped[str | None] = mapped_column(String, nullable=True)
    bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    device: Mapped[str | None] = mapped_column(String, nullable=True)
    outcome: Mapped[str | None] = mapped_column(String, nullable=True)
    raw: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )

    incident: Mapped[Incident | None] = relationship(back_populates="events")


class ActorBaseline(Base):
    """A per-actor behavioral baseline (M5 Stage 2 — UEBA), upserted as new events arrive
    rather than an append-only log — one row per actor, always reflecting current
    learned-normal. `hour_counts`/`location_counts`/`ip_counts` are simple running counts;
    `daily_volume` is a bounded rolling window of per-day file-access counts (oldest days
    dropped as new ones are added). `event_count` is the cold-start gate other code checks
    before trusting this baseline over a static threshold — see app.baselines.aggregation.
    """

    __tablename__ = "actor_baselines"
    __table_args__ = (
        UniqueConstraint("account_id", "actor", name="uq_actor_baselines_account_actor"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    actor: Mapped[str] = mapped_column(String, nullable=False)
    hour_counts: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    location_counts: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    ip_counts: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    daily_volume: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Detection max-out Stage B — resource-sensitivity + anti-poisoning ramp detection (see
    # app.baselines.aggregation.BaselineSnapshot). All default to empty so every pre-Stage-B
    # row round-trips unchanged.
    sensitive_classes_seen: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    daily_sensitive_count: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    long_term_daily_volume: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    long_term_daily_sensitive_count: Mapped[dict] = mapped_column(
        _JSONVariant, nullable=False, default=dict
    )
    # Detection max-out Stage D — decayed long-dwell/low-signal accumulator (see
    # app.baselines.aggregation.project_suspicious_pattern_score). Decay is computed against
    # `last_updated` below, which already exists and already advances on every persist —
    # no separate timestamp column needed for this.
    suspicious_pattern_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    last_updated: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class ActorThreatLevel(Base):
    """Early-warning sensor Stage 1 — a live, decayed 0-100 per-actor score fed by precursor
    signals from BOTH the email pipeline (Case verdicts, simulation clicks) and the events
    pipeline (Stage D's weak-signal categories, real findings) — see app.threat_level.
    aggregation/hooks. Upserted like ActorBaseline (one row per actor, not append-only).
    `last_updated` is the decay clock; `recent_signals`/`score_history` are both bounded,
    same discipline as every other per-actor JSON field in this codebase."""

    __tablename__ = "actor_threat_levels"
    __table_args__ = (
        UniqueConstraint("account_id", "actor", name="uq_actor_threat_levels_account_actor"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    actor: Mapped[str] = mapped_column(String, nullable=False)
    current_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    recent_signals: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    score_history: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    last_updated: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class EarlyWarningAlert(Base):
    """Early-warning sensor Stage 2 — a persisted, human-facing alert distinct from a full
    Incident: raised when an actor's ActorThreatLevel crosses into the "attack_forming" band
    (app.threat_level.aggregation.compute_band), i.e. multiple CORROBORATING precursor
    signals at different kill-chain stages, never a single signal (see
    app.early_warning.hooks.evaluate_actors). Not append-only like RemediationAction/Label:
    one row per "episode" of attack-forming, upserted while status stays "active" (its
    score/signal_timeline/recommended_actions snapshot refreshes as the chain keeps
    evolving) so the analyst never sees duplicate alerts for the same forming chain;
    `created_at` is set once, at the FIRST crossing, and never reset by later refreshes.
    Acknowledged rows are kept (not deleted) as historical record, same audit-trail
    philosophy as RemediationAction/Label."""

    __tablename__ = "early_warning_alerts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    actor: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, default="active")  # "active" | "acknowledged"
    score: Mapped[float] = mapped_column(Float, nullable=False)
    signal_timeline: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    recommended_actions: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Plain email string, not a User FK — same convention as RemediationAction.actor.
    acknowledged_by: Mapped[str | None] = mapped_column(String, nullable=True)


class AutonomyPolicy(Base):
    """An account's autonomy configuration (M6 Stage 1; account-scoped since M8 Stage 2) —
    one row per account, upserted (same pattern as TrainingRecommendation/ActorBaseline),
    not append-only. `rules`/`exclusions` are plain JSON, parsed into
    app.autonomy.policy.Policy dataclasses by the route layer — this row is the persisted
    form, not the evaluation interface."""

    __tablename__ = "autonomy_policies"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    level: Mapped[str] = mapped_column(String, nullable=False, default="L0")
    rules: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    exclusions: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    blast_radius_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    blast_radius_window_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    halted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # D5 graduated autonomy (app.autonomy.engine). `tier` is the ceiling: the engine performs
    # only actions at or below it. Every account starts in shadow mode (logs would-haves, acts
    # on nothing). `kill_switch` stops all autonomy instantly. The M6 `level`/`rules` fields
    # above are kept for history but no longer drive anything.
    tier: Mapped[str] = mapped_column(String, nullable=False, default="L1", server_default="L1")
    shadow_mode: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=sa_true())
    kill_switch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class AutonomyAction(Base):
    """Append-only audit log of every autonomy policy decision (M6 Stage 1) — the
    compliance-evidence trail. Written for every decision (auto_execute, require_approval,
    AND skip), not just executed ones, so "every action produces a complete audit log
    record" holds unconditionally. Triggered by a case OR an incident (dual-parent FK +
    CHECK, same pattern as Label/RemediationAction) since the M6 action catalog spans
    both email cases and activity incidents. `policy_rule` is a snapshot of the matched
    rule at decision time, since the live policy can change later and the audit record
    must reflect what actually applied."""

    __tablename__ = "autonomy_actions"
    __table_args__ = (
        CheckConstraint(
            "(case_id IS NOT NULL) != (incident_id IS NOT NULL)",
            name="ck_autonomy_actions_exactly_one_parent",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="CASCADE"), nullable=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True
    )
    trigger_finding_id: Mapped[str] = mapped_column(String, nullable=False)
    action_type: Mapped[str] = mapped_column(String, nullable=False)
    target: Mapped[str] = mapped_column(String, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    policy_rule: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    decision: Mapped[str] = mapped_column(String, nullable=False)
    # "executed" | "reversed" | "pending_approval" | "skipped" | "halted" | "execution_failed"
    # (the last one, M6 Stage 2: a real connector's execute() raised — recorded, not crashed)
    status: Mapped[str] = mapped_column(String, nullable=False)
    result: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    reversible: Mapped[bool] = mapped_column(Boolean, nullable=False)
    mapped_controls: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    # D5 (app.autonomy.engine/runner). Null on M6 rows. `engine` is "d5" for engine rows.
    engine: Mapped[str | None] = mapped_column(String, nullable=True)
    tier: Mapped[str | None] = mapped_column(String, nullable=True)
    rule_id: Mapped[str | None] = mapped_column(String, nullable=True)
    mode: Mapped[str | None] = mapped_column(String, nullable=True)  # "shadow" | "active"
    within_tier: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # How to undo: {"kind": ..., "description": ..., "before": {...}} — the prior state the
    # undo restores. Present on every D5 row, performed or not.
    undo: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    actor: Mapped[str | None] = mapped_column(String, nullable=True)  # "system" or a user's email
    decided_by: Mapped[str | None] = mapped_column(String, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reversed_by: Mapped[str | None] = mapped_column(String, nullable=True)
    reversed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class GraphIntegration(Base):
    """An account's connection to its own Microsoft 365 tenant (M6 Stage 2) — one row per
    account. Only the non-secret `tenant_id` lives here; the Microsoft Graph app registration's
    client_id/client_secret are a single, global Render env var pair shared across every
    account (see app.core.config.settings), not stored per-account. `is_enabled` lets an admin
    pause real Graph actions without deleting the connection (falls back to MockConnector —
    see app.autonomy.connector_factory)."""

    __tablename__ = "graph_integrations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    connected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class SimulationDomain(Base):
    """A domain this account has proven control of via a DNS TXT record, and therefore may
    target with phishing-simulation campaigns (M9 Stage 1). Unlike Invite/RefreshToken tokens,
    `verification_token` is deliberately NOT hashed: it isn't a bearer credential that grants
    access to anything if leaked — it's published in public DNS on purpose, and the real
    security boundary is DNS control itself (only whoever can edit this domain's DNS can ever
    make the check pass), not secrecy of the token string."""

    __tablename__ = "simulation_domains"
    __table_args__ = (
        UniqueConstraint("account_id", "domain", name="uq_simulation_domains_account_domain"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    domain: Mapped[str] = mapped_column(String, nullable=False)
    verification_token: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class SimulationCampaign(Base):
    """An admin-authored, admin-authorized phishing-simulation send (M9 Stage 1). Recipients
    are immutable once created — Stage 1 has no add/remove-recipient endpoint — which keeps
    the domain-verification gate a single point-in-time check at creation with no TOCTOU gap
    between "verified" and "sent". `authorized_by_user_id`/`authorized_at` are the durable,
    queryable half of the authorization gate (app.api.routes.simulation checks these before
    ever calling the sender); the AuditLogEntry emitted alongside is the "who did what, when"
    trail, not the enforcement mechanism itself."""

    __tablename__ = "simulation_campaigns"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String, nullable=False)
    # Key into app.simulation.templates.TEMPLATES — not a FK, since the template catalog is a
    # fixed Python dict in Stage 1, not a DB table.
    template_id: Mapped[str] = mapped_column(String, nullable=False)
    # "draft" | "authorized" | "sending" | "sent" | "send_failed"
    status: Mapped[str] = mapped_column(String, nullable=False, default="draft")
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    authorized_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    authorized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # True iff Mailgun credentials / the simulation-sending domain were unconfigured at send
    # time — see the connector_factory-style graceful fallback in app.simulation.mailgun_sender.
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Computed and stored only at send time (depends on server config, which could change
    # between campaign creation and send) — null while status is "draft"/"authorized".
    from_address: Mapped[str | None] = mapped_column(String, nullable=True)

    recipients: Mapped[list["SimulationRecipient"]] = relationship(
        back_populates="campaign", cascade="all, delete-orphan"
    )


class SimulationRecipient(Base):
    """One targeted address within a campaign (M9 Stage 1). `account_id` is duplicated here
    alongside `campaign_id` — same pattern as Label duplicating account_id alongside
    case_id/incident_id — so every query and cross-tenant check can filter directly on
    account_id without an extra join through campaigns.

    `token_hash` is nullable and only populated at send time: the raw per-recipient tracking
    token is generated the moment it's about to be embedded in the outbound email (or the
    dry-run preview URL) and is never persisted or returned via any API response — only its
    SHA-256 hash is stored (same principle as Invite.token_hash), looked up via
    app.auth.security.hash_token() when GET /api/sim/track/{token} is hit.

    CRITICAL: no column on this table is ever written from the landing page's "submit" event.
    `submitted_at`/`submit_count` record only the fact and time of a submission event, never
    any value a trainee typed into the fake form. There is no Text/String/JSON column here (or
    anywhere in this schema) shaped to hold a credential — this is a structural property of
    the table, not an application-level choice to leave a credential column unpopulated.

    `reported_at`/`report_count` (M9 Stage 2) are an INDEPENDENT signal, deliberately not part
    of the `status` ratchet above — reporting a simulation email is a good outcome that can
    happen with or without a prior click (the ideal case is a report with no click at all), so
    it must never advance or regress `status`; see app.simulation.policy.advance_status, which
    is untouched by reporting. `department` is free text supplied by the admin per-recipient at
    campaign-creation time — there is no employee directory anywhere in this codebase (these
    are the customer's own staff being tested, not Cordon User rows), so it's whatever was most
    recently supplied for that email across campaigns, with no cross-campaign validation."""

    __tablename__ = "simulation_recipients"
    __table_args__ = (
        UniqueConstraint("campaign_id", "email", name="uq_simulation_recipients_campaign_email"),
        Index("ix_simulation_recipients_account_id", "account_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    campaign_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("simulation_campaigns.id", ondelete="CASCADE"), nullable=False
    )
    email: Mapped[str] = mapped_column(String, nullable=False)
    token_hash: Mapped[str | None] = mapped_column(String, nullable=True, unique=True)
    # "pending" | "sent" | "send_failed" | "clicked" | "submitted" — monotonic ratchet, see
    # app.simulation.policy.advance_status.
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    send_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    mailgun_message_id: Mapped[str | None] = mapped_column(String, nullable=True)
    clicked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    click_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    submit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    department: Mapped[str | None] = mapped_column(String, nullable=True)
    reported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    report_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    campaign: Mapped[SimulationCampaign] = relationship(back_populates="recipients")


class SimulationEvent(Base):
    """Append-only raw click/submit log (M9 Stage 1) — same "summary column on the parent +
    append-only event table" split already used by Label/RemediationAction elsewhere in this
    schema. SimulationRecipient's status/clicked_at/submitted_at is the fast, queryable ratchet
    used by the send-gate and list views; this table is the full forensic history (a recipient
    can click more than once). Never carries anything a trainee typed — only
    event_type/occurred_at/ip_address."""

    __tablename__ = "simulation_events"
    __table_args__ = (Index("ix_simulation_events_recipient_id", "recipient_id"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    campaign_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("simulation_campaigns.id", ondelete="CASCADE"), nullable=False
    )
    recipient_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("simulation_recipients.id", ondelete="CASCADE"), nullable=False
    )
    event_type: Mapped[str] = mapped_column(String, nullable=False)  # "click" | "submit" | "report"
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    ip_address: Mapped[str | None] = mapped_column(String, nullable=True)


class SimulationTrainingRecommendation(Base):
    """Current human-risk training recommendation for a recipient of phishing-simulation
    campaigns (M9 Stage 2) — one row per (account, recipient email), upserted inline inside
    GET /api/sim/track/{token} whenever a click/submit event fires (see
    app.api.routes.simulation._upsert_training_recommendation), refreshed (score only) on a
    later report event for the same recipient. Distinct from TrainingRecommendation (M4
    Stage 3), which is the same general shape but driven by real analyzed Case hits, not
    simulation outcomes — reusing that table would let two unrelated recompute paths clobber
    the same (account_id, recipient) row."""

    __tablename__ = "simulation_training_recommendations"
    __table_args__ = (
        UniqueConstraint(
            "account_id", "recipient", name="uq_simulation_training_recommendations_account_recipient"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    recipient: Mapped[str] = mapped_column(String, nullable=False)
    template_id: Mapped[str] = mapped_column(String, nullable=False)
    template_name: Mapped[str] = mapped_column(String, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    first_flagged_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class TrustedVendorDomain(Base):
    """A customer-supplied domain explicitly trusted as an established vendor/partner (M8
    Stage 3a) — separate from and independent of history-derived "established" senders
    (app.sender_history.aggregation.classify_sender): this bypasses the cold-start entirely,
    so a known vendor an admin adds on day one is never flagged FIRST_CONTACT_SENDER /
    UNKNOWN_VENDOR_CLAIM, and becomes part of the comparison basis for
    LOOKALIKE_OF_KNOWN_SENDER even with zero prior Case history for it. Shaped like
    SimulationDomain (a zero-to-many per-account list), not AutonomyPolicy (one row per
    account)."""

    __tablename__ = "trusted_vendor_domains"
    __table_args__ = (
        UniqueConstraint("account_id", "domain", name="uq_trusted_vendor_domains_account_domain"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    domain: Mapped[str] = mapped_column(String, nullable=False)
    label: Mapped[str | None] = mapped_column(String, nullable=True)
    added_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class SenderObservation(Base):
    """Header metadata from one analyzed email, the raw material for per-sender behavioral
    baselines (app.sender_baseline). Recorded for every distinct email an account analyzes,
    including clean mail the add-ons don't save as a Case, because a baseline has to be built
    from a sender's normal mail. Deliberately metadata only: no subject, body, recipients or
    attachments. Unique per (account, content hash), so re-analyzing the same email never
    counts twice. Read only within settings.sender_history_lookback_days and purged after it."""

    __tablename__ = "sender_observations"
    __table_args__ = (
        UniqueConstraint("account_id", "content_hash", name="uq_sender_observations_account_hash"),
        Index("ix_sender_observations_account_from", "account_id", "from_addr"),
        Index("ix_sender_observations_account_domain", "account_id", "from_domain"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    from_addr: Mapped[str] = mapped_column(String, nullable=False)  # lowercased
    from_domain: Mapped[str] = mapped_column(String, nullable=False)  # registrable domain
    content_hash: Mapped[str] = mapped_column(String, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    # Hour (0-23, UTC) from the message's own Date header; null if missing/unparseable.
    message_hour_utc: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sending_ip: Mapped[str | None] = mapped_column(String, nullable=True)
    sending_country: Mapped[str | None] = mapped_column(String, nullable=True)
    # "originating" | "spf_client_ip" | "received_chain": countries are only ever compared
    # against prior countries from the same source.
    country_source: Mapped[str | None] = mapped_column(String, nullable=True)
    sending_provider: Mapped[str | None] = mapped_column(String, nullable=True)
    reply_to_domain: Mapped[str | None] = mapped_column(String, nullable=True)
    return_path_domain: Mapped[str | None] = mapped_column(String, nullable=True)
    auth_pass: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verdict: Mapped[str] = mapped_column(String, nullable=False)
    # Sender-domain origin baseline (app.sender_baseline.domain_origin): the submitting origin
    # (X-Originating-IP or earliest external hop) and the sending server, as netblocks.
    origin_netblock: Mapped[str | None] = mapped_column(String, nullable=True)
    sending_netblock: Mapped[str | None] = mapped_column(String, nullable=True)
    origin_country: Mapped[str | None] = mapped_column(String, nullable=True)


class Investigation(Base):
    """Agentic investigation layer output (M10 Stage 1) for a flagged Case or Incident —
    assembles Cordon's OWN already-persisted signals (sender history, correlated cases/
    incidents/events for the actor(s) involved, threat-intel hits already found by the
    indicator/detection engines, early-warning threat level, UEBA findings from correlated
    incidents, and the triggering case's own indicators) into one structured record, plus an
    optional LLM-generated grounded narrative (app.investigation.llm_summary) and recommended
    response steps mapped from the existing deterministic playbooks
    (app.remediation.playbook/intrusion_playbook). Deliberately scoped to data Cordon already
    has — no external SOC/threat source is ever queried here. Recommends only; nothing here
    executes an action (see recommended_steps's docstring-equivalent in
    app.investigation.build).

    Exactly one of case_id/incident_id is set (CHECK constraint, same dual-parent pattern as
    Label/RemediationAction/AutonomyAction). Upserted per (account, case_id) or (account,
    incident_id) rather than append-only — see the UniqueConstraints below: re-investigating
    (the on-demand "Investigate" action, or an automatic re-trigger) replaces the prior
    record's context/summary in place, since an investigation reflects CURRENT best-available
    evidence, not a log of past runs. (Label/RemediationAction stay append-only because they
    record a human's/operator's decision history; this table records a machine-assembled
    snapshot that's meant to be refreshed, not accumulated.)
    """

    __tablename__ = "investigations"
    __table_args__ = (
        CheckConstraint(
            "(case_id IS NOT NULL) != (incident_id IS NOT NULL)",
            name="ck_investigations_exactly_one_parent",
        ),
        UniqueConstraint("case_id", name="uq_investigations_case_id"),
        UniqueConstraint("incident_id", name="uq_investigations_incident_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="CASCADE"), nullable=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    # "auto" (fired by a verdict-crossing Case/Incident creation) | "manual" (the "Investigate"
    # action on an already-existing case/incident).
    trigger: Mapped[str] = mapped_column(String, nullable=False)
    # The primary actor this investigation correlated events/incidents/threat-level/UEBA
    # against — the targeted recipient for a case (their account is what could actually show
    # signs of compromise), or the incident's own actor. None if no actor could be resolved
    # (e.g. a case with no recipient address).
    actor: Mapped[str | None] = mapped_column(String, nullable=True)
    # Snapshot of the triggering case/incident's own already-final verdict/score, duplicated
    # here so a list view never needs a join back to cases/incidents.
    verdict: Mapped[str] = mapped_column(String, nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    # {domain, classification, seen_count, first_seen, last_seen, is_trusted_vendor} or {} —
    # see app.investigation.gather.SenderIntelligence. Empty for an incident-triggered
    # investigation (no sender to profile).
    sender_intelligence: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    # Other Case rows from the same sender (bounded, see settings.investigation_max_related_cases) —
    # both "other emails from this actor" and the raw material for the blast-radius scope below.
    related_cases: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    # Other Incident rows naming the same actor (bounded).
    related_incidents: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    # Threat-intel-backed indicators/findings already detected by the email indicator engine
    # (SENDER_DOMAIN_KNOWN_BAD, SENDER_IP_KNOWN_MALICIOUS, LINK_KNOWN_MALICIOUS) and the
    # events detection engine (EVENT_IP_KNOWN_MALICIOUS on a related incident) — never
    # independently re-queried against the threat-intel snapshot here, so this can never
    # disagree with what the detection engines themselves already found.
    threat_intel_hits: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    # {score, band, trend} read from ActorThreatLevel for `actor`, or None if the actor has
    # no threat-level row yet.
    threat_level: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    # UEBA/detection findings (app.models.schemas.Finding, serialized) pulled from
    # related_incidents — never recomputed here.
    ueba_findings: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    # Ordered (oldest first) {timestamp, type, description, source, source_id} entries
    # assembled from the case delivery, related cases, related incidents, and correlated
    # events — see app.investigation.gather.TimelineEntry.
    timeline: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    # {other_recipients_targeted: [...], possible_account_compromise: bool,
    # compromise_signals: [...], affected_summary: str} — see app.investigation.gather's
    # build_scope.
    scope: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    # Recommended response steps, same shape as app.remediation.playbook.PlaybookStep,
    # derived via the EXISTING deterministic playbook engine (generate_playbook /
    # generate_intrusion_playbook) from the triggering case's indicators or incident's
    # findings — recommendation only, nothing here executes anything.
    recommended_steps: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    # Grounded LLM narrative (app.investigation.llm_summary) — None whenever
    # ENABLE_LLM_REASONING is off, no API key is configured, the call fails, or the response
    # cites evidence outside what was actually gathered (fails closed, same contract as
    # app.reasoning.llm_analyst). The deterministic fields above are always populated
    # regardless of whether this narrative exists.
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary_model: Mapped[str | None] = mapped_column(String, nullable=True)
    # "strong" | "moderate" | "thin" — the model's own assessment of how much it had to go
    # on, required whenever `summary` is populated. None alongside summary=None.
    summary_evidence_strength: Mapped[str | None] = mapped_column(String, nullable=True)
    # M10 Stage 2, the bounded investigation agent (app.investigation.agent). report: the
    # structured result {claims, hypothesis, confidence, campaign, blast_radius,
    # recommendation, unsupported_claims_removed, ...}. evidence: the numbered EV list every
    # claim cites. tool_trace: which read-only tools ran, in order. input_fingerprint: hash of
    # the evidence + verdict, so an unchanged re-investigation skips the LLM. engine: "agent"
    # (LLM-written, verified) or "rules" (deterministic). All null on older rows.
    report: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    evidence: Mapped[list | None] = mapped_column(_JSONVariant, nullable=True)
    tool_trace: Mapped[list | None] = mapped_column(_JSONVariant, nullable=True)
    input_fingerprint: Mapped[str | None] = mapped_column(String, nullable=True)
    engine: Mapped[str | None] = mapped_column(String, nullable=True)
    # D6 multi-agent orchestration (app.orchestration): each agent's attributed contribution,
    # the conflicts found and how they were resolved, and the consolidated synthesis.
    # Recommend-only. multi_agent_fingerprint lets an unchanged case reuse stored LLM wording.
    multi_agent: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    multi_agent_fingerprint: Mapped[str | None] = mapped_column(String, nullable=True)


class CaseCampaign(Base):
    """A group of Cases Cordon judged to be one campaign (D5 GROUP_CAMPAIGN action, or a
    person). Membership is Case.campaign_id. Created by a reversible engine action, whose undo
    clears the ids it set and deletes the campaign once empty."""

    __tablename__ = "case_campaigns"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    signature: Mapped[str | None] = mapped_column(String, nullable=True)
    title: Mapped[str] = mapped_column(String, nullable=False)
    created_by_action_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


class CordonListEntry(Base):
    """The account's in-Cordon watchlist/blocklist (D5). Lives entirely inside Cordon: a
    blocklisted sender/domain adds a scored finding to future mail
    (app.indicators.account_lists), a watched sender/domain/IP an informational one. Nothing
    here touches a mailbox or any external system. Deactivated, never deleted, so the audit
    trail keeps what was listed and when."""

    __tablename__ = "cordon_list_entries"
    __table_args__ = (
        Index("ix_cordon_list_entries_account_active", "account_id", "active"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String, nullable=False)  # "sender" | "domain" | "ip"
    list_name: Mapped[str] = mapped_column(String, nullable=False)  # "watch" | "block"
    value: Mapped[str] = mapped_column(String, nullable=False)  # lowercased
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    source_action_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    added_by: Mapped[str] = mapped_column(String, nullable=False, default="system")
    reason: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    removed_by: Mapped[str | None] = mapped_column(String, nullable=True)


class Notification(Base):
    """An in-app notification for an account's members (D5 NOTIFY action). Retracted, not
    deleted, when the action that created it is undone."""

    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notifications_account_created", "account_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="CASCADE"), nullable=True
    )
    action_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    title: Mapped[str] = mapped_column(String, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retracted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ---- D7 live auto-quarantine (app.remediation_d7) -------------------------------------------


class MailboxRemediationPolicy(Base):
    """One per account. D7 is off until the owner calibrates and enables it; there is no
    shadow mode. `owner_user_id` + `mailbox_address` pin it to the owner's own Gmail: a
    directive is only ever issued to that user's API key, for that mailbox, and only when the
    mailbox is also in settings.d7_allowed_mailboxes (the CASA gate)."""

    __tablename__ = "mailbox_remediation_policies"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    mailbox_address: Mapped[str | None] = mapped_column(String, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    score_floor: Mapped[int] = mapped_column(Integer, nullable=False, default=95, server_default="95")
    max_moves_per_hour: Mapped[int] = mapped_column(Integer, nullable=False, default=5, server_default="5")
    notify_email: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    calibrated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    calibrated_floor: Mapped[int | None] = mapped_column(Integer, nullable=True)
    halted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    halt_reason: Mapped[str | None] = mapped_column(String, nullable=True)
    # Set by the add-on at the end of every successful cordonTick; null until the first one.
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Campaign clawback / retro-hunt: a separate hourly cap for sweep-originated moves.
    max_campaign_moves_per_hour: Mapped[int] = mapped_column(
        Integer, nullable=False, default=10, server_default="10"
    )
    last_retrohunt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class MailboxAction(Base):
    """One per directive: the D7 audit row. `kind` "move" | "undo". A directive names exactly
    one Gmail message id; there is no query or list form anywhere in the protocol.
    status: issued -> claimed -> executed | aborted | failed | expired; a move whose undo
    completed becomes "undone"."""

    __tablename__ = "mailbox_actions"
    __table_args__ = (
        Index("ix_mailbox_actions_account_issued", "account_id", "issued_at"),
        Index("ix_mailbox_actions_sweep", "sweep_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    parent_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)  # an undo's move
    kind: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    mailbox_address: Mapped[str] = mapped_column(String, nullable=False)
    gmail_message_id: Mapped[str] = mapped_column(String, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    label: Mapped[str] = mapped_column(String, nullable=False)
    nonce: Mapped[str] = mapped_column(String, nullable=False)
    gate: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    undone_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    actor: Mapped[str] = mapped_column(String, nullable=False)
    undo_source: Mapped[str | None] = mapped_column(String, nullable=True)  # addon | app | manual
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Set on a move found by a campaign sweep or retro-hunt (D7Sweep.id); null for normal moves.
    sweep_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)


class CampaignIndicator(Base):
    """One indicator value seen on this account's malicious cases (sender, sender domain,
    subject fingerprint, URL, URL domain, attachment SHA-256). Used to plan campaign sweeps
    and retro-hunts. Values are normalized and lowercased; no body text is ever stored."""

    __tablename__ = "campaign_indicators"
    __table_args__ = (
        UniqueConstraint("account_id", "kind", "value", name="uq_campaign_indicators_account_kind_value"),
        Index("ix_campaign_indicators_account_first_seen", "account_id", "first_seen_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String, nullable=False)
    value: Mapped[str] = mapped_column(String, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    first_case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    case_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")


class D7Sweep(Base):
    """A search plan handed to the add-on: Gmail search predicates (criteria only, never a
    move) plus a move budget. Every message the add-on finds still goes through /inbound and
    gets its own gate, its own signed single-message directive and its own claim.
    kind: "campaign" (siblings of one executed move) | "retrohunt" (recent history for
    newly known-bad indicators). status: open | complete | expired."""

    __tablename__ = "d7_sweeps"
    __table_args__ = (Index("ix_d7_sweeps_account_created", "account_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String, nullable=False)
    seed_case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    seed_action_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    predicates: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    budget: Mapped[int] = mapped_column(Integer, nullable=False)
    lookback_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String, nullable=False, default="open")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    moved_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    withheld_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")


class CalibrationRun(Base):
    """A one-shot D7 backtest over the owner's recent received mail. `rows` holds metadata
    only (date, sender, truncated subject, score, verdict, gate checks), never a body."""

    __tablename__ = "d7_calibration_runs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    score_floor: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, default="running")  # running | complete
    rows: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RuleFeedback(Base):
    """A false-positive signal against one rule that fired on an auto-moved email the owner
    then restored. Recorded and surfaced; never applied to weights automatically."""

    __tablename__ = "rule_feedback"
    __table_args__ = (Index("ix_rule_feedback_account_indicator", "account_id", "indicator_id"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    action_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    indicator_id: Mapped[str] = mapped_column(String, nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False, default="false_positive")
    source: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


class DetonationResult(Base):
    """One provider's verdict on one URL or attachment (app.detonation), cached per account.
    kind: url | file. key: the normalized URL or the SHA-256. provider: urlscan | virustotal |
    static. status: pending | complete | error | skipped | dry_run | quota. verdict: malicious |
    suspicious | clean | unknown. `behavior` holds observed behavior (VT sandbox highlights or the
    isolated static worker's findings); `screenshot_path` a file under the detonation storage dir.
    Never holds attachment bytes."""

    __tablename__ = "detonation_results"
    __table_args__ = (
        UniqueConstraint("account_id", "kind", "key", "provider", name="uq_detonation_key"),
        Index("ix_detonation_case", "case_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    # The case that first asked for this result (others share it through the cache).
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    kind: Mapped[str] = mapped_column(String, nullable=False)
    key: Mapped[str] = mapped_column(String, nullable=False)
    provider: Mapped[str] = mapped_column(String, nullable=False)
    # Display name (an attachment's filename as the static worker saw it).
    label: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    reason: Mapped[str | None] = mapped_column(String, nullable=True)
    verdict: Mapped[str | None] = mapped_column(String, nullable=True)
    categories: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    detections: Mapped[int | None] = mapped_column(Integer, nullable=True)
    behavior: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    screenshot_path: Mapped[str | None] = mapped_column(String, nullable=True)
    report_ref: Mapped[str | None] = mapped_column(String, nullable=True)
    provider_ref: Mapped[str | None] = mapped_column(String, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    submitted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class LinkToken(Base):
    """An opaque token for the /r/{token} interstitial: maps to one stored URL, per account.
    The token grants nothing but a warning page and, after an explicit click, a redirect to a
    URL Cordon already flagged, so it's stored as-is (stable per account+URL)."""

    __tablename__ = "link_tokens"
    __table_args__ = (UniqueConstraint("account_id", "url_hash", name="uq_link_token_url"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    token: Mapped[str] = mapped_column(String, nullable=False, unique=True)
    url: Mapped[str] = mapped_column(String, nullable=False)
    url_hash: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


# ---- Deception layer: canaries + honeytokens (app.deception) -------------------------------


class Canary(Base):
    """A decoy only an attacker would touch. Cordon records interaction with its own token and
    never contacts whoever tripped it. Retired, not deleted, so trip history stays.

    type: url | cred_string | honeytoken_address | decoy_doc. `value` is the fake credential
    string (cred_string) or the lowercased decoy address (honeytoken_address); it is Cordon-
    generated or admin-supplied, never attacker data. `planted_at` is where the admin says it's
    planted (free text)."""

    __tablename__ = "canaries"
    __table_args__ = (Index("ix_canaries_account_type", "account_id", "type"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    type: Mapped[str] = mapped_column(String, nullable=False)
    label: Mapped[str] = mapped_column(String, nullable=False)
    token: Mapped[str] = mapped_column(String, nullable=False, unique=True)
    value: Mapped[str | None] = mapped_column(String, nullable=True)
    planted_at: Mapped[str | None] = mapped_column(String, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_trip_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    trip_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    # Not "metadata": that name is reserved on declarative models.
    meta: Mapped[dict | None] = mapped_column("metadata", _JSONVariant, nullable=True)


class CanaryTrip(Base):
    """One recorded interaction with a canary: an HTTP hit on its trip URL, or an analyzed email
    that was addressed to a decoy / carried a canary credential. IP and user-agent are what the
    client claimed; both can be spoofed."""

    __tablename__ = "canary_trips"
    __table_args__ = (Index("ix_canary_trips_canary_at", "canary_id", "at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    canary_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("canaries.id", ondelete="CASCADE"), nullable=False
    )
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    source: Mapped[str] = mapped_column(String, nullable=False)  # http | email
    ip: Mapped[str | None] = mapped_column(String, nullable=True)
    forwarded_for: Mapped[str | None] = mapped_column(String, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String, nullable=True)
    referer: Mapped[str | None] = mapped_column(String, nullable=True)
    automated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    # Email trips: the sender and subject of the message that hit the decoy.
    detail: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)


class TakedownPolicy(Base):
    """Per-account takedown-reporting settings (app.takedown). `reporters` maps phishtank |
    google_webrisk | apwg | registrar → bool; a reporter still needs its environment flag and key,
    and nothing is sent while TAKEDOWN_DRY_RUN is on."""

    __tablename__ = "takedown_policies"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=sa_true())
    confidence_threshold: Mapped[str] = mapped_column(String, nullable=False, default="high", server_default="high")
    reporters: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    updated_by: Mapped[str | None] = mapped_column(String, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


class TakedownReport(Base):
    """One phishing URL from one confirmed case, and what happened at each reporter.

    `targets` maps reporter → {status, mode, reason, recipient, submitted_at, response, payload}
    where status is queued | deferred | dry_run | sent | skipped | halted | error | cancelled and
    payload is exactly what was (or, in dry run, would have been) sent. Never read by scoring or
    D7. `status` is the rollup: queued | deferred | done | halted | cancelled | expired."""

    __tablename__ = "takedown_reports"
    __table_args__ = (
        Index("ix_takedown_reports_indicator", "indicator"),
        Index("ix_takedown_reports_domain", "domain"),
        Index("ix_takedown_reports_account_case", "account_id", "case_id"),
        Index("ix_takedown_reports_status_due", "status", "not_before"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    indicator: Mapped[str] = mapped_column(String, nullable=False)
    indicator_kind: Mapped[str] = mapped_column(String, nullable=False, default="url", server_default="url")
    domain: Mapped[str | None] = mapped_column(String, nullable=True)
    basis: Mapped[list] = mapped_column(_JSONVariant, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String, nullable=False, default="queued")
    targets: Mapped[dict] = mapped_column(_JSONVariant, nullable=False, default=dict)
    evidence_ref: Mapped[dict | None] = mapped_column(_JSONVariant, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancelled_by: Mapped[str | None] = mapped_column(String, nullable=True)
