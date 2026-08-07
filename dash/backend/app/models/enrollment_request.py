"""A machine asking to enrol, awaiting an administrator's decision.

This is the interactive counterpart to an enrolment token. A token proves in
advance that an administrator authorized a specific install, which is what a
silent fleet deployment needs and what nobody is present to supply when a person
double-clicks an installer. Instead the machine asks, and an administrator decides
afterwards.

Nothing is issued before that decision. The request carries only the endpoint's
own certificate-signing request, so no certificate, key, or policy exists until it
is approved — an unapproved request is inert, and a denied one never becomes
anything.

What makes the decision safe is the verification code. It is derived from the
public key inside the CSR, so it identifies the exact key that would be certified.
An administrator matching the code shown on the machine in front of them against
the one shown in VulnaDash is confirming that this request came from that machine,
which a self-reported hostname alone can never establish.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Enum, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.mixins import CreatedAtMixin, UUIDPrimaryKeyMixin
from app.models.enums import EnrollmentRequestStatus, ProbeKind


class EnrollmentRequest(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """An unauthenticated enrolment request awaiting approval."""

    __tablename__ = "enrollment_requests"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    site_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[EnrollmentRequestStatus] = mapped_column(
        Enum(EnrollmentRequestStatus, native_enum=False, length=16, validate_strings=True),
        nullable=False,
        default=EnrollmentRequestStatus.PENDING,
        index=True,
    )
    # Fixed by the site's open-enrolment setting, never chosen by the requester,
    # so an installer cannot ask to become a network-scoped Scout.
    probe_kind: Mapped[ProbeKind] = mapped_column(
        Enum(ProbeKind, native_enum=False, length=16, validate_strings=True),
        nullable=False,
        default=ProbeKind.AGENT,
    )

    # The requester's own CSR. Held rather than acted on: it is signed only if an
    # administrator approves, and discarded otherwise.
    csr_pem: Mapped[str] = mapped_column(Text, nullable=False)
    # SHA-256 of the CSR's public key, and the short form an administrator reads.
    # Deriving the code from the key is what binds the approval to this exact
    # request rather than to a name anyone could claim.
    public_key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    verification_code: Mapped[str] = mapped_column(String(16), nullable=False)

    # Self-reported, and treated as such: shown to help an administrator recognize
    # the machine, never trusted to identify it.
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Observed by the server rather than claimed, so it is worth showing.
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # A request nobody acts on stops being offerable rather than waiting forever.
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # Set once approved; the requester collects both by polling.
    probe_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    # The issued certificate, held here only until the requester collects it.
    # Kept separate from ``csr_pem`` so that "what was asked for" and "what was
    # granted" never share a field — a denied request must be able to discard the
    # first without any ambiguity about whether the second ever existed.
    certificate_pem: Mapped[str | None] = mapped_column(Text, nullable=True)
