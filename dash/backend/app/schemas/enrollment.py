"""Enrollment schemas: token creation and the probe enrollment exchange."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.models.enums import EnrollmentTokenStatus, EnrollmentTokenTtl, ProbeKind

_TTL_FIELD = Field(
    default=None,
    description=(
        "Token lifetime: '15m', '8h', or 'unlimited' for a token that never "
        "expires. Omit to use the deployment's configured default."
    ),
)
_MAX_ENROLLMENTS_FIELD = Field(
    default=1,
    ge=1,
    description=(
        "How many endpoints this token may enroll. 1 is single-use; null means "
        "unlimited, which should be paired with revoking the token afterwards."
    ),
)


class EnrollmentTokenCreate(BaseModel):
    """Admin request to mint an enrollment token for a site."""

    site_id: uuid.UUID
    probe_name: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=1024)
    probe_kind: ProbeKind = Field(
        default=ProbeKind.SCOUT,
        description="Whether this token enrolls a network Scout or a self-scoped agent",
    )
    ttl: EnrollmentTokenTtl | None = _TTL_FIELD
    max_enrollments: int | None = _MAX_ENROLLMENTS_FIELD


class EnrollmentTokenCreated(BaseModel):
    """Response containing the token secret (shown only once)."""

    id: uuid.UUID
    site_id: uuid.UUID
    probe_name: str
    probe_kind: ProbeKind
    token: str = Field(description="The enrollment secret — store it now; it is not retrievable")
    short_code: str = Field(description="Human-readable code for out-of-band verification")
    expires_at: datetime | None = Field(description="Null when the token never expires")
    max_enrollments: int | None = Field(description="Null when unlimited")


class EnrollmentTokenRead(BaseModel):
    """A token's non-secret state, for listing and revocation decisions.

    Carries neither the secret nor its hash: a token is unrecoverable once
    minted, and listing must not weaken that.
    """

    id: uuid.UUID
    site_id: uuid.UUID
    probe_name: str
    probe_kind: ProbeKind
    description: str | None
    short_code: str
    status: EnrollmentTokenStatus
    expires_at: datetime | None
    max_enrollments: int | None
    enrollment_count: int
    revoked_at: datetime | None
    last_used_at: datetime | None
    created_at: datetime


class EnrollmentCommandRequest(BaseModel):
    """Admin request for a per-site install command."""

    site_id: uuid.UUID
    probe_name: str = Field(default="remote-scout", min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=1024)
    probe_kind: ProbeKind = Field(
        default=ProbeKind.SCOUT,
        description="Whether this token enrolls a network Scout or a self-scoped agent",
    )
    ttl: EnrollmentTokenTtl | None = _TTL_FIELD
    max_enrollments: int | None = _MAX_ENROLLMENTS_FIELD


class EnrollmentCommandResponse(BaseModel):
    """A token plus ready-to-copy install commands (secret shown once)."""

    site_id: uuid.UUID
    probe_name: str
    probe_kind: ProbeKind
    token: str = Field(description="The enrollment secret — store it now; it is not retrievable")
    short_code: str = Field(description="Human-readable code for out-of-band verification")
    expires_at: datetime | None = Field(description="Null when the token never expires")
    max_enrollments: int | None = Field(description="Null when unlimited")
    server_url: str
    commands: dict[str, str]
    verification: str


class EnrollRequest(BaseModel):
    """Probe-submitted enrollment: a valid token and a PEM certificate request."""

    token: str = Field(min_length=1, max_length=512)
    csr_pem: str = Field(description="PEM-encoded PKCS#10 certificate-signing request")
    hostname: str | None = Field(
        default=None,
        max_length=255,
        description=(
            "Self-reported hostname, used only to name the probe when one token "
            "enrolls many endpoints. Never used for any authorization decision."
        ),
    )
    encryption_public_key_b64: str | None = Field(
        default=None,
        min_length=44,
        max_length=44,
        description="Base64 raw X25519 public key used only for per-job credential envelopes",
    )


class EnrollResponse(BaseModel):
    """The issued client certificate and the material the probe must persist."""

    probe_id: uuid.UUID
    site_id: uuid.UUID
    certificate_pem: str = Field(description="Issued client certificate (PEM)")
    ca_certificate_pem: str = Field(description="Orchestrator CA certificate (PEM)")
    certificate_fingerprint: str
    certificate_expires_at: datetime
    signing_public_key_b64: str = Field(
        description="Base64 raw Ed25519 public key used to verify jobs and policy"
    )
