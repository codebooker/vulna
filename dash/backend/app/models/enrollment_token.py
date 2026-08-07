"""Probe enrollment token (build plan Section 10).

The secret token value is never stored — only its SHA-256 hash — so a database
read cannot recover a usable token.

A token is single-use by default, which is what a Scout install needs. Rolling out
a fleet of agents needs the opposite: one token redeemed by many hosts, so
``max_enrollments`` may be raised or set to unlimited, and ``expires_at`` may be
omitted entirely for a token that never ages out. Those two together are a
long-lived shared secret, so ``revoked_at`` exists to end a token's life the
moment a rollout finishes or a token is suspected of leaking. Revocation and
expiry are checked independently, and either one alone is disqualifying.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.mixins import CreatedAtMixin, UUIDPrimaryKeyMixin
from app.models.enums import ProbeKind


def _as_utc(value: datetime) -> datetime:
    """Treat a naive timestamp as UTC, as SQLite-backed reads can produce."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


class EnrollmentToken(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """A revocable token that authorizes one or more probe enrollments."""

    __tablename__ = "enrollment_tokens"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    site_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # SHA-256 hex of the token secret; the secret itself is shown once and never stored.
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    # Short human-readable code for out-of-band verification / display.
    short_code: Mapped[str] = mapped_column(String(16), nullable=False)
    # Suggested probe identity, applied when the token is consumed.
    probe_name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    # The kind of probe this token may enroll. A token cannot be redeemed for a
    # different kind than the administrator minted it for, so an agent installer
    # can never produce a network-scoped Scout.
    probe_kind: Mapped[ProbeKind] = mapped_column(
        Enum(ProbeKind, native_enum=False, length=16, validate_strings=True),
        nullable=False,
        default=ProbeKind.SCOUT,
        server_default=ProbeKind.SCOUT.value,
    )

    # Auto-approve the resulting probe on enrollment (the internal single-host
    # local Scout). Never set for admin-minted tokens; the enrolled Scout still
    # gets no network scope until the operator approves one.
    auto_approve: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # NULL means the token never expires. Only an explicit operator choice
    # produces that, and such a token should be revoked once its rollout is done.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # How many probes this token may enroll in total; ``0`` means unlimited.
    #
    # Zero rather than NULL because SQLAlchemy treats a None attribute as "no
    # value supplied" and applies the column default, which would silently turn a
    # requested "unlimited" into single-use. A non-nullable integer has no such
    # ambiguity, and it matches how the rest of the system already reads a zero
    # ceiling (see the endpoint's own limit enforcement). The API surface keeps
    # the friendlier ``null`` and translates at the boundary.
    max_enrollments: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    # Enrollments already redeemed. Compared against ``max_enrollments`` under the
    # row lock the enrollment handler takes, so concurrent redemptions cannot
    # exceed the cap.
    enrollment_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    # Set when an administrator ends the token's life early. Independent of
    # expiry: a revoked token is refused even if it has not expired and has
    # enrollments remaining.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # First and most recent redemption. ``used_by_probe_id`` names the most recent
    # probe; the full set is recoverable from the audit log.
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    used_by_probe_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)

    def is_redeemable(self, now: datetime) -> bool:
        """Whether this token may still enroll a probe at ``now``.

        Every disqualifying condition is checked; the caller must not infer
        redeemability from any single field.
        """
        if self.revoked_at is not None:
            return False
        if self.expires_at is not None and _as_utc(self.expires_at) < now:
            return False
        # A zero cap is unlimited, so only a positive cap can be exhausted.
        return not self.max_enrollments or self.enrollment_count < self.max_enrollments
