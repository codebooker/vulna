"""Enrollment-token generation and hashing.

Token secrets are high-entropy and shown to the operator exactly once; only the
SHA-256 hash is persisted. A short code is generated alongside for out-of-band
display/verification.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from app.models.enrollment_token import EnrollmentToken
from app.models.enums import EnrollmentTokenStatus, EnrollmentTokenTtl

_TOKEN_PREFIX = "vscout"  # noqa: S105  (identifying prefix, not a secret)

_TTL_DURATIONS: dict[EnrollmentTokenTtl, timedelta | None] = {
    EnrollmentTokenTtl.FIFTEEN_MINUTES: timedelta(minutes=15),
    EnrollmentTokenTtl.EIGHT_HOURS: timedelta(hours=8),
    # No duration at all: the token never ages out and must be revoked instead.
    EnrollmentTokenTtl.UNLIMITED: None,
}


def expiry_for_ttl(
    ttl: EnrollmentTokenTtl | None, *, now: datetime, default_minutes: int
) -> datetime | None:
    """Resolve a requested TTL to an absolute expiry, or ``None`` for no expiry.

    Omitting the TTL keeps the deployment's configured default so existing
    callers, including the single-host installer, are unaffected.
    """
    if ttl is None:
        return now + timedelta(minutes=default_minutes)
    duration = _TTL_DURATIONS[ttl]
    return None if duration is None else now + duration


def token_status(token: EnrollmentToken, now: datetime) -> EnrollmentTokenStatus:
    """Classify a token for display.

    Revocation is reported ahead of expiry and exhaustion: when an administrator
    has ended a token deliberately, that is the fact worth surfacing.
    """
    if token.revoked_at is not None:
        return EnrollmentTokenStatus.REVOKED
    if token.expires_at is not None and _as_utc(token.expires_at) < now:
        return EnrollmentTokenStatus.EXPIRED
    if token.max_enrollments and token.enrollment_count >= token.max_enrollments:
        return EnrollmentTokenStatus.EXHAUSTED
    return EnrollmentTokenStatus.ACTIVE


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


@dataclass(frozen=True)
class GeneratedToken:
    """A freshly generated enrollment token."""

    secret: str  # shown to the operator once; never stored
    token_hash: str  # persisted
    short_code: str  # persisted; safe to display


def hash_token(secret: str) -> str:
    """Return the SHA-256 hex digest used to look up a token secret."""
    return hashlib.sha256(secret.strip().encode("utf-8")).hexdigest()


def generate_token() -> GeneratedToken:
    """Generate a new enrollment token (secret + stored hash + short code)."""
    secret = f"{_TOKEN_PREFIX}_{secrets.token_urlsafe(32)}"
    short_code = secrets.token_hex(4).upper()  # 8 hex chars
    return GeneratedToken(
        secret=secret,
        token_hash=hash_token(secret),
        short_code=short_code,
    )
