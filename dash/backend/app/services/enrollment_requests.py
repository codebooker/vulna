"""Interactive enrolment: a machine asks, an administrator decides.

The security of this rests on one idea. An unauthenticated request can claim any
hostname it likes, so the hostname cannot be what an administrator approves. What
they approve is a *key*: the verification code is derived from the public key
inside the submitted CSR, and that same key is the one the issued certificate
binds to.

So when an administrator reads the code off the screen of the machine in front of
them and matches it in VulnaDash, they are confirming that this request came from
that machine. An attacker who submits a look-alike request gets a different key and
therefore a different code, and no amount of naming their host convincingly changes
that.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrollment_request import EnrollmentRequest
from app.models.enums import EnrollmentRequestStatus, ProbeKind
from app.models.site import Site


class EnrollmentRequestError(ValueError):
    """Raised when a request cannot be accepted or decided."""


def public_key_fingerprint(csr_pem: str) -> str:
    """SHA-256 of the CSR's public key, in DER form.

    Fingerprinting the key rather than the CSR is deliberate: two CSRs for the same
    key differ byte for byte (subject, attributes, signature) while denoting the
    same identity, and it is the key that the certificate ultimately binds.
    """
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
    except ValueError as exc:
        raise EnrollmentRequestError("The certificate request is not valid PEM") from exc
    if not csr.is_signature_valid:
        # A CSR whose signature does not verify does not demonstrate possession of
        # the private key, which is the only thing a CSR is for.
        raise EnrollmentRequestError("The certificate request is not self-signed correctly")
    der = csr.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def verification_code(fingerprint: str) -> str:
    """The short code an administrator matches against the endpoint's screen.

    Eight hex characters in two groups. Short enough to read across a desk and
    retype without error, and derived from the fingerprint so it cannot be chosen:
    an attacker cannot steer their request towards a code that matches someone
    else's machine without finding a key whose fingerprint collides on those digits.
    """
    upper = fingerprint.upper()
    return f"{upper[:4]}-{upper[4:8]}"


async def create_request(
    session: AsyncSession,
    *,
    site: Site,
    csr_pem: str,
    hostname: str | None,
    source_ip: str | None,
    ttl_minutes: int,
    max_pending_per_site: int,
    now: datetime | None = None,
) -> EnrollmentRequest:
    """Record a machine's request to enrol at a site.

    Nothing is issued here. The request is inert until an administrator decides it,
    which is what makes accepting it from an unauthenticated caller reasonable.
    """
    if not site.allow_open_enrollment:
        raise EnrollmentRequestError("This site does not accept enrolment requests")

    now = now or datetime.now(UTC)
    fingerprint = public_key_fingerprint(csr_pem)

    # A machine that submits twice — a retried installer, a restarted service —
    # should find its existing request rather than create a second one an
    # administrator has to disambiguate.
    existing = await session.scalar(
        select(EnrollmentRequest).where(
            EnrollmentRequest.site_id == site.id,
            EnrollmentRequest.public_key_fingerprint == fingerprint,
            EnrollmentRequest.status == EnrollmentRequestStatus.PENDING,
        )
    )
    if existing is not None:
        return existing

    # An unauthenticated endpoint is a queue anyone can fill, and a flooded queue
    # is one an administrator stops reading — which is how a real rogue request
    # gets approved. Cap it, and refuse rather than silently dropping.
    pending = await session.scalar(
        select(func.count())
        .select_from(EnrollmentRequest)
        .where(
            EnrollmentRequest.site_id == site.id,
            EnrollmentRequest.status == EnrollmentRequestStatus.PENDING,
            EnrollmentRequest.expires_at > now,
        )
    )
    if (pending or 0) >= max_pending_per_site:
        raise EnrollmentRequestError(
            "This site already has the maximum number of pending enrolment requests"
        )

    request = EnrollmentRequest(
        organization_id=site.organization_id,
        site_id=site.id,
        status=EnrollmentRequestStatus.PENDING,
        # Fixed by the server. An installer asks to enrol; it does not get to say
        # what kind of endpoint it becomes.
        probe_kind=ProbeKind.AGENT,
        csr_pem=csr_pem,
        public_key_fingerprint=fingerprint,
        verification_code=verification_code(fingerprint),
        hostname=(hostname or "").strip()[:255] or None,
        source_ip=source_ip,
        expires_at=now + timedelta(minutes=ttl_minutes),
    )
    session.add(request)
    await session.flush()
    return request


def request_status(request: EnrollmentRequest, now: datetime) -> EnrollmentRequestStatus:
    """The effective status, treating a lapsed pending request as expired.

    Derived rather than stored so a request stops being approvable the moment it
    lapses, without depending on a sweep having run.
    """
    if request.status is not EnrollmentRequestStatus.PENDING:
        return request.status
    expires = request.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    if expires < now:
        return EnrollmentRequestStatus.EXPIRED
    return EnrollmentRequestStatus.PENDING


def require_decidable(request: EnrollmentRequest, now: datetime) -> None:
    """Refuse to decide a request that is no longer pending."""
    effective = request_status(request, now)
    if effective is EnrollmentRequestStatus.PENDING:
        return
    if effective is EnrollmentRequestStatus.EXPIRED:
        raise EnrollmentRequestError("This enrolment request has expired")
    raise EnrollmentRequestError(f"This enrolment request was already {effective.value}")


def mark_denied(
    request: EnrollmentRequest, *, decided_by: uuid.UUID | None, now: datetime
) -> None:
    request.status = EnrollmentRequestStatus.DENIED
    request.decided_at = now
    request.decided_by = decided_by
    # The key material is of no further use and is not kept.
    request.csr_pem = ""
