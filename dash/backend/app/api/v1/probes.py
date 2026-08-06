"""VulnaScout probe endpoints.

Two audiences share the ``/probes`` prefix:

* **Administrators** mint enrollment tokens and manage probe lifecycle
  (list, get, approve, revoke, disable), authenticated as users.
* **Probes** enroll (token-gated), heartbeat, and poll for jobs, authenticated
  by their mutual-TLS client certificate (see ``app.api.probe_auth``).

Static probe-facing routes (``/enroll``, ``/enrollment-tokens``) are declared
before the ``/{probe_id}`` routes so they are matched correctly.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.context import RequestContext, get_request_context
from app.api.probe_auth import CurrentProbe
from app.auth.dependencies import StepUpIdentity, require_permission
from app.auth.site_scope import get_accessible_site, site_scope_clause
from app.core.config import Settings, get_settings
from app.db.session import get_session
from app.models.credential import CredentialTest, CredentialUsageAudit
from app.models.enrollment_request import EnrollmentRequest
from app.models.enrollment_token import EnrollmentToken
from app.models.enums import (
    ActorType,
    CredentialTestStatus,
    CredentialUsageStatus,
    EnrollmentRequestStatus,
    EnrollmentTokenStatus,
    JobMode,
    JobStatus,
    ProbeKind,
    ProbeStatus,
    SoftwareInventorySource,
)
from app.models.pentest_session import PentestSession
from app.models.probe import Probe
from app.models.probe_result_upload import ProbeResultUpload
from app.models.scan_job import ScanJob
from app.models.scan_job_attempt import ScanJobAttempt
from app.models.site import Site
from app.models.user import User
from app.schemas.common import Page
from app.schemas.enrollment import (
    EnrollmentCommandRequest,
    EnrollmentCommandResponse,
    EnrollmentRequestCreate,
    EnrollmentRequestCreated,
    EnrollmentRequestPoll,
    EnrollmentRequestRead,
    EnrollmentTokenCreate,
    EnrollmentTokenCreated,
    EnrollmentTokenRead,
    EnrollRequest,
    EnrollResponse,
)
from app.schemas.job import JobStatusUpdate, ResultIngestSummary, ResultUploadEnvelope
from app.schemas.probe import (
    CertificateStatus,
    CredentialedScanToggle,
    HeartbeatRequest,
    HeartbeatResponse,
    PentestToggle,
    PolicyStatus,
    ProbeRead,
    ProbeUpdate,
    serialize_probe,
)
from app.services import enrollment_requests, reaper, workflow_dispatch
from app.services import networks as networks_service
from app.services import pentest as pentest_service
from app.services.audit import record_audit
from app.services.ca import CertificateAuthorityError, certificate_fingerprint, get_ca
from app.services.enrollment import (
    expiry_for_ttl,
    generate_token,
    hash_token,
    token_status,
)
from app.services.findings import ingest_findings
from app.services.ingest import ingest_nmap_result, store_scan_artifact
from app.services.nmap_parser import NmapParseError
from app.services.notifications import EventType, NotificationEvent
from app.services.notify import emit_event
from app.services.nuclei_parser import parse_nuclei_jsonl
from app.services.policy import build_policy_document
from app.services.remediation import (
    finalize_scanner_verification,
    resolve_unobserved_inventory_findings,
)
from app.services.remote_scout import build_install_commands
from app.services.scan_observability import (
    apply_progress,
    build_failure_log,
    sanitize_failure_message,
    sanitize_label,
)
from app.services.signing import document_hash, get_signer
from app.services.software_correlation import SCANNER_NAME as SOFTWARE_SCANNER_NAME
from app.services.software_correlation import (
    correlate_asset_software,
    correlate_operating_system,
)
from app.services.software_inventory import SoftwareInventoryError, ingest_inventory
from app.services.testssl_parser import TestsslParseError, parse_testssl_json
from app.services.zap_parser import ZapParseError, parse_zap_json

# Upper bound on a single result upload (defense against oversized payloads).
_MAX_RESULT_BYTES = 25 * 1024 * 1024
_MAX_RESULT_ENVELOPE_BYTES = (_MAX_RESULT_BYTES * 4 // 3) + 16 * 1024
_RESULT_ENVELOPE_CONTENT_TYPE = "application/vnd.vulna.result+json"
_RESULT_FORMATS_BY_SCANNER = {
    "nmap": "nmap_xml",
    "nuclei": "nuclei_jsonl",
    "testssl": "testssl_json",
    "zap": "zap_json",
    "metasploit": "metasploit_json",
    "ssh_inventory": "software_inventory_json",
    "winrm_inventory": "software_inventory_json",
    "windows_inventory": "software_inventory_json",
}

# Inventory collectors, whatever their transport, upload the same payload schema
# and are ingested the same way.
_INVENTORY_SOURCES_BY_SCANNER = {
    "ssh_inventory": SoftwareInventorySource.SSH,
    "winrm_inventory": SoftwareInventorySource.WINRM,
    "windows_inventory": SoftwareInventorySource.AGENT,
}

router = APIRouter(prefix="/probes", tags=["probes"])

# A suggested client heartbeat cadence; also used for the "expiring soon" window.
_HEARTBEAT_INTERVAL_SECONDS = 60
_CERT_EXPIRING_SOON = timedelta(days=14)
_JOB_LEASE_DURATION = timedelta(minutes=3)
_ACTIVE_ATTEMPT_STATUSES = {"offered", "accepted", "running"}
_TERMINAL_ATTEMPT_STATUSES = {
    "completed",
    "failed",
    "cancelled",
    "expired",
    "rejected_by_probe",
}


_UNSAFE_HOSTNAME_CHARS = re.compile(r"[^A-Za-z0-9._-]+")

# Stored cap meaning "no limit". See EnrollmentToken.max_enrollments.
_UNLIMITED_ENROLLMENTS = 0


def _enrolled_probe_name(token: EnrollmentToken, hostname: str | None) -> str:
    """Choose the display name for a newly enrolled probe.

    A single-use token names exactly one probe, so the administrator's chosen name
    is honored verbatim — existing behavior. A token that enrolls many endpoints
    cannot work that way: every probe in the fleet would share one name. There the
    endpoint's self-reported hostname is preferred, with a random discriminator as
    the fallback so a hundred nameless agents are still individually identifiable.

    The hostname is display metadata only. It is sanitized and length-bounded, and
    nothing derives authority from it — the kind, site, and scope all come from
    the token and the administrator.
    """
    if token.max_enrollments == 1:
        return token.probe_name
    cleaned = _UNSAFE_HOSTNAME_CHARS.sub("-", (hostname or "").strip()).strip("-._")[:255]
    return cleaned or f"{token.probe_name[:240]}-{secrets.token_hex(4)}"


def _utc(value: datetime | None) -> datetime | None:
    """Force a timestamp to be timezone-aware UTC.

    A value just assigned in this request is aware, while the same value read back
    from the database can be naive. Without normalizing, the identical token
    serializes two different ways depending on whether the row was cached.
    """
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _serialize_enrollment_token(token: EnrollmentToken, now: datetime) -> EnrollmentTokenRead:
    return EnrollmentTokenRead(
        id=token.id,
        site_id=token.site_id,
        probe_name=token.probe_name,
        probe_kind=token.probe_kind,
        description=token.description,
        short_code=token.short_code,
        status=token_status(token, now),
        expires_at=_utc(token.expires_at),
        max_enrollments=token.max_enrollments or None,
        enrollment_count=token.enrollment_count,
        revoked_at=_utc(token.revoked_at),
        last_used_at=_utc(token.last_used_at),
        created_at=_utc(token.created_at) or token.created_at,
    )


def _attempt_response_headers(attempt: ScanJobAttempt) -> dict[str, str]:
    return {
        "X-Vulna-Attempt-ID": str(attempt.id),
        "X-Vulna-Lease-ID": str(attempt.lease_id),
        "X-Vulna-Fencing-Token": str(attempt.fencing_token),
        "X-Vulna-Lease-Expires-At": attempt.lease_expires_at.isoformat(),
    }


def _result_idempotency_key(
    job_id: uuid.UUID, stage: str, scanner: str, raw: bytes, *, complete: bool
) -> str:
    digest = hashlib.sha256()
    digest.update(f"{job_id}\0{stage}\0{scanner}\0".encode())
    digest.update(b"1\0" if complete else b"0\0")
    digest.update(raw)
    return digest.hexdigest()


def _parse_attempt_headers(
    attempt_id: str | None, lease_id: str | None, fencing_token: str | None
) -> tuple[uuid.UUID, uuid.UUID, int]:
    if not attempt_id or not lease_id or not fencing_token:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Job attempt, lease, and fencing headers are required",
        )
    try:
        parsed_attempt = uuid.UUID(attempt_id)
        parsed_lease = uuid.UUID(lease_id)
        parsed_fence = int(fencing_token)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Job attempt headers are invalid",
        ) from exc
    if parsed_fence < 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Job fencing token is invalid",
        )
    return parsed_attempt, parsed_lease, parsed_fence


async def _require_current_attempt(
    session: AsyncSession,
    *,
    job: ScanJob,
    probe: Probe,
    attempt_id: str | None,
    lease_id: str | None,
    fencing_token: str | None,
    now: datetime,
    allow_terminal: bool = False,
) -> ScanJobAttempt:
    parsed_attempt, parsed_lease, parsed_fence = _parse_attempt_headers(
        attempt_id, lease_id, fencing_token
    )
    attempt = await session.scalar(
        select(ScanJobAttempt)
        .where(
            ScanJobAttempt.id == parsed_attempt,
            ScanJobAttempt.scan_job_id == job.id,
            ScanJobAttempt.probe_id == probe.id,
            ScanJobAttempt.lease_id == parsed_lease,
            ScanJobAttempt.fencing_token == parsed_fence,
        )
        .with_for_update()
    )
    latest_fence = await session.scalar(
        select(func.max(ScanJobAttempt.fencing_token)).where(ScanJobAttempt.scan_job_id == job.id)
    )
    if attempt is None or latest_fence != parsed_fence:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This job attempt has been fenced by a newer execution",
        )
    attempt_expiry = (
        attempt.lease_expires_at
        if attempt.lease_expires_at.tzinfo
        else attempt.lease_expires_at.replace(tzinfo=UTC)
    )
    if attempt.status in _ACTIVE_ATTEMPT_STATUSES and attempt_expiry <= now:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This job attempt lease has expired",
        )
    if attempt.status in _TERMINAL_ATTEMPT_STATUSES and not allow_terminal:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This job attempt is already terminal",
        )
    return attempt


async def _reclaim_expired_attempts(session: AsyncSession, probe: Probe, now: datetime) -> None:
    rows = (
        await session.execute(
            select(ScanJobAttempt, ScanJob)
            .join(ScanJob, ScanJob.id == ScanJobAttempt.scan_job_id)
            .where(
                ScanJobAttempt.probe_id == probe.id,
                ScanJobAttempt.status.in_(_ACTIVE_ATTEMPT_STATUSES),
                ScanJobAttempt.lease_expires_at <= now,
                ScanJob.status.in_([JobStatus.OFFERED, JobStatus.ACCEPTED, JobStatus.RUNNING]),
            )
            .with_for_update(skip_locked=True)
        )
    ).all()
    for attempt, job in rows:
        latest_fence = await session.scalar(
            select(func.max(ScanJobAttempt.fencing_token)).where(
                ScanJobAttempt.scan_job_id == job.id
            )
        )
        if latest_fence != attempt.fencing_token:
            continue
        attempt.status = "expired"
        attempt.finished_at = now
        expires = job.expires_at if job.expires_at.tzinfo else job.expires_at.replace(tzinfo=UTC)
        if expires <= now:
            job.status = JobStatus.EXPIRED
            job.finished_at = now
        elif job.cancel_requested_at is not None:
            job.status = JobStatus.CANCELLED
            job.finished_at = now
        else:
            job.status = JobStatus.QUEUED
            job.offered_at = None
            job.accepted_at = None
    # The API session intentionally disables autoflush. Make reclaimed jobs
    # visible to the immediately following queued-job selection in this poll.
    if rows:
        await session.flush()


# ---------------------------------------------------------------------------
# Admin: enrollment tokens
# ---------------------------------------------------------------------------


@router.post(
    "/enrollment-tokens",
    response_model=EnrollmentTokenCreated,
    status_code=status.HTTP_201_CREATED,
    summary="Create a one-time probe enrollment token",
)
async def create_enrollment_token(
    payload: EnrollmentTokenCreate,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    _step_up: StepUpIdentity,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> EnrollmentTokenCreated:
    """Mint an enrollment token for a site (Administrator only)."""
    await get_accessible_site(session, admin, payload.site_id, permission_key="scouts.manage")

    generated = generate_token()
    expires_at = expiry_for_ttl(
        payload.ttl,
        now=datetime.now(UTC),
        default_minutes=settings.enrollment_token_ttl_minutes,
    )
    token = EnrollmentToken(
        organization_id=admin.organization_id,
        site_id=payload.site_id,
        token_hash=generated.token_hash,
        short_code=generated.short_code,
        probe_name=payload.probe_name,
        description=payload.description,
        probe_kind=payload.probe_kind,
        created_by=admin.id,
        expires_at=expires_at,
        # null on the wire means unlimited, which is stored as zero.
        max_enrollments=payload.max_enrollments or _UNLIMITED_ENROLLMENTS,
    )
    session.add(token)
    await session.flush()

    record_audit(
        session,
        action="probe.enrollment_token_created",
        actor=admin,
        organization_id=admin.organization_id,
        target_type="enrollment_token",
        target_id=token.id,
        source_ip=context.source_ip,
        user_agent=context.user_agent,
        request_id=context.request_id,
        # A token that never expires or has no enrollment cap is a long-lived
        # shared secret; record both so the audit trail shows what was authorized.
        metadata={
            "site_id": str(payload.site_id),
            "short_code": generated.short_code,
            "probe_kind": payload.probe_kind.value,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "max_enrollments": payload.max_enrollments,
        },
    )
    return EnrollmentTokenCreated(
        id=token.id,
        site_id=token.site_id,
        probe_name=token.probe_name,
        probe_kind=token.probe_kind,
        token=generated.secret,
        short_code=generated.short_code,
        expires_at=expires_at,
        max_enrollments=token.max_enrollments or None,
    )


@router.post(
    "/enrollment-command",
    response_model=EnrollmentCommandResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add a VulnaScout: mint a token and build install commands",
)
async def create_enrollment_command(
    payload: EnrollmentCommandRequest,
    request: Request,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    _step_up: StepUpIdentity,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> EnrollmentCommandResponse:
    """Mint a single-use enrollment token for a site and return copy-paste install
    commands. The token is short-lived, hashed centrally, and passed via the
    environment (not argv) so it does not linger in process listings. Every command
    routes through the signature-verifying bootstrap."""
    await get_accessible_site(session, admin, payload.site_id, permission_key="scouts.manage")

    generated = generate_token()
    expires_at = expiry_for_ttl(
        payload.ttl,
        now=datetime.now(UTC),
        default_minutes=settings.enrollment_token_ttl_minutes,
    )
    token = EnrollmentToken(
        organization_id=admin.organization_id,
        site_id=payload.site_id,
        token_hash=generated.token_hash,
        short_code=generated.short_code,
        probe_name=payload.probe_name,
        description=payload.description,
        probe_kind=payload.probe_kind,
        created_by=admin.id,
        expires_at=expires_at,
        # null on the wire means unlimited, which is stored as zero.
        max_enrollments=payload.max_enrollments or _UNLIMITED_ENROLLMENTS,
    )
    session.add(token)
    await session.flush()

    record_audit(
        session,
        action="probe.enrollment_command_created",
        actor=admin,
        organization_id=admin.organization_id,
        target_type="enrollment_token",
        target_id=token.id,
        source_ip=context.source_ip,
        user_agent=context.user_agent,
        request_id=context.request_id,
        metadata={
            "site_id": str(payload.site_id),
            "short_code": generated.short_code,
            "probe_kind": payload.probe_kind.value,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "max_enrollments": payload.max_enrollments,
        },
    )

    server_url = str(settings.public_base_url or request.base_url).rstrip("/")
    lifetime = (
        "This token does not expire; revoke it when the rollout is complete."
        if expires_at is None
        else "This token expires."
    )
    reuse = (
        "It may be reused by any number of endpoints."
        if payload.max_enrollments is None
        else f"It may be used {payload.max_enrollments} time(s)."
    )
    return EnrollmentCommandResponse(
        site_id=token.site_id,
        probe_name=token.probe_name,
        probe_kind=token.probe_kind,
        token=generated.secret,
        short_code=generated.short_code,
        expires_at=expires_at,
        max_enrollments=token.max_enrollments or None,
        server_url=server_url,
        commands=build_install_commands(settings, server_url, generated.secret, token.probe_name),
        verification=(
            f"Confirm the short code '{generated.short_code}' matches on the endpoint at "
            f"enrollment. {lifetime} {reuse} Enrolling does NOT authorize any target — "
            "approve a scope afterwards."
        ),
    )


@router.get(
    "/enrollment-tokens",
    response_model=Page[EnrollmentTokenRead],
    summary="List enrollment tokens (admin)",
)
async def list_enrollment_tokens(
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    site_id: Annotated[uuid.UUID | None, Query(description="Filter by site")] = None,
    active_only: Annotated[bool, Query(description="Only tokens still redeemable")] = False,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[EnrollmentTokenRead]:
    """List minted tokens and their state so an operator can revoke one.

    Secrets are unrecoverable by design and are never included; a token is
    identified for revocation by its id and short code.
    """
    now = datetime.now(UTC)
    filters = [
        EnrollmentToken.organization_id == admin.organization_id,
        site_scope_clause(admin, EnrollmentToken.site_id, permission_key="scouts.manage"),
    ]
    if site_id is not None:
        await get_accessible_site(session, admin, site_id, permission_key="scouts.manage")
        filters.append(EnrollmentToken.site_id == site_id)

    total = await session.scalar(
        select(func.count()).select_from(EnrollmentToken).where(*filters)
    )
    rows = list(
        (
            await session.execute(
                select(EnrollmentToken)
                .where(*filters)
                .order_by(EnrollmentToken.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        ).scalars()
    )
    items = [_serialize_enrollment_token(row, now) for row in rows]
    if active_only:
        # Filtered after serialization so "redeemable" is decided by exactly the
        # same rule the enrollment handler applies, not a re-derived SQL predicate.
        items = [item for item in items if item.status is EnrollmentTokenStatus.ACTIVE]
    return Page[EnrollmentTokenRead](
        items=items, total=total or 0, limit=limit, offset=offset
    )


@router.post(
    "/enrollment-tokens/{token_id}/revoke",
    response_model=EnrollmentTokenRead,
    summary="Revoke an enrollment token (admin)",
)
async def revoke_enrollment_token(
    token_id: uuid.UUID,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    _step_up: StepUpIdentity,
    session: Annotated[AsyncSession, Depends(get_session)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> EnrollmentTokenRead:
    """End a token's life immediately, before it expires or is exhausted.

    This is the control that bounds a long-lived or unlimited token: once revoked
    the secret is inert even though it is still a valid-looking string in whatever
    installer or script it was pasted into. Already-enrolled probes are unaffected
    — revoking a token is not revoking the endpoints it produced.
    """
    token = await session.scalar(
        select(EnrollmentToken).where(
            EnrollmentToken.id == token_id,
            EnrollmentToken.organization_id == admin.organization_id,
            site_scope_clause(admin, EnrollmentToken.site_id, permission_key="scouts.manage"),
        )
    )
    if token is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Enrollment token not found"
        )
    now = datetime.now(UTC)
    if token.revoked_at is None:
        token.revoked_at = now
        token.revoked_by = admin.id
        await session.flush()
        record_audit(
            session,
            action="probe.enrollment_token_revoked",
            actor=admin,
            organization_id=admin.organization_id,
            target_type="enrollment_token",
            target_id=token.id,
            source_ip=context.source_ip,
            user_agent=context.user_agent,
            request_id=context.request_id,
            metadata={
                "short_code": token.short_code,
                "enrollment_count": token.enrollment_count,
            },
        )
    # Idempotent: revoking an already-revoked token returns its state unchanged
    # rather than erroring, so a retried click is harmless.
    return _serialize_enrollment_token(token, now)


# ---------------------------------------------------------------------------
# Interactive enrolment: a machine asks, an administrator decides
# ---------------------------------------------------------------------------


@router.post(
    "/enrollment-requests",
    response_model=EnrollmentRequestCreated,
    status_code=status.HTTP_201_CREATED,
    summary="Ask to enrol this machine (no token; requires approval)",
)
async def create_enrollment_request(
    payload: EnrollmentRequestCreate,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> EnrollmentRequestCreated:
    """Record a machine's request to enrol, for an administrator to decide.

    Unauthenticated by necessity — the whole point is that nobody is present to
    supply a token — and safe because nothing is issued here. The request holds
    only the machine's own certificate-signing request; no certificate, key, or
    policy exists until somebody approves it.
    """
    site = await session.scalar(
        select(Site).where(func.lower(Site.code) == payload.site_code.strip().lower())
    )
    # A wrong site code and a site with open enrolment disabled are answered
    # identically, so an unauthenticated caller cannot enumerate which sites exist
    # or which are currently accepting requests.
    unavailable = HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="This site is not accepting enrolment requests",
    )
    if site is None:
        raise unavailable
    try:
        request = await enrollment_requests.create_request(
            session,
            site=site,
            csr_pem=payload.csr_pem,
            hostname=payload.hostname,
            source_ip=context.source_ip,
            ttl_minutes=settings.enrollment_request_ttl_minutes,
            max_pending_per_site=settings.enrollment_request_max_pending_per_site,
        )
    except enrollment_requests.EnrollmentRequestError as exc:
        if "does not accept" in str(exc):
            raise unavailable from exc
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    record_audit(
        session,
        action="probe.enrollment_requested",
        actor_type=ActorType.SYSTEM,
        organization_id=site.organization_id,
        target_type="enrollment_request",
        target_id=request.id,
        source_ip=context.source_ip,
        request_id=context.request_id,
        metadata={
            "site_id": str(site.id),
            "hostname": request.hostname,
            "verification_code": request.verification_code,
        },
    )
    return EnrollmentRequestCreated(
        request_id=request.id,
        verification_code=request.verification_code,
        status=EnrollmentRequestStatus.PENDING,
        expires_at=request.expires_at,
    )


@router.get(
    "/enrollment-requests/{request_id}/status",
    response_model=EnrollmentRequestPoll,
    summary="Poll an enrolment request, collecting its certificate once approved",
)
async def poll_enrollment_request(
    request_id: uuid.UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> EnrollmentRequestPoll:
    """Report a request's state, and hand over the issued material once approved.

    Unauthenticated, and safe for the same reason the identifier is: the response
    carries a certificate for a key only the requesting machine holds the private
    half of. Knowing the identifier is not enough to use what it returns.
    """
    request = await session.get(EnrollmentRequest, request_id)
    if request is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Enrolment request not found"
        )
    now = datetime.now(UTC)
    effective = enrollment_requests.request_status(request, now)
    if effective is not EnrollmentRequestStatus.APPROVED or request.probe_id is None:
        return EnrollmentRequestPoll(status=effective)

    probe = await session.get(Probe, request.probe_id)
    if probe is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="The approved endpoint no longer exists"
        )
    ca = get_ca(settings)
    return EnrollmentRequestPoll(
        status=EnrollmentRequestStatus.APPROVED,
        enrollment=EnrollResponse(
            probe_id=probe.id,
            site_id=probe.site_id,
            certificate_pem=request.certificate_pem or "",
            ca_certificate_pem=ca.cert_pem.decode("utf-8"),
            certificate_fingerprint=probe.certificate_fingerprint,
            certificate_expires_at=probe.certificate_expires_at or now,
            signing_public_key_b64=get_signer().public_key_raw_b64,
        ),
    )


@router.get(
    "/enrollment-requests",
    response_model=Page[EnrollmentRequestRead],
    summary="List enrolment requests awaiting a decision (admin)",
)
async def list_enrollment_requests(
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    site_id: Annotated[uuid.UUID | None, Query(description="Filter by site")] = None,
    pending_only: Annotated[bool, Query()] = True,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[EnrollmentRequestRead]:
    """List requests for an administrator to match against a machine's screen."""
    now = datetime.now(UTC)
    filters = [
        EnrollmentRequest.organization_id == admin.organization_id,
        site_scope_clause(admin, EnrollmentRequest.site_id, permission_key="scouts.manage"),
    ]
    if site_id is not None:
        await get_accessible_site(session, admin, site_id, permission_key="scouts.manage")
        filters.append(EnrollmentRequest.site_id == site_id)
    if pending_only:
        # Expressed in the query rather than applied to the page, so the total is
        # the number of requests actually awaiting a decision and paging past the
        # first page does not silently thin out.
        filters.append(EnrollmentRequest.status == EnrollmentRequestStatus.PENDING)
        filters.append(EnrollmentRequest.expires_at > now)

    total = await session.scalar(
        select(func.count()).select_from(EnrollmentRequest).where(*filters)
    )
    rows = list(
        (
            await session.execute(
                select(EnrollmentRequest)
                .where(*filters)
                .order_by(EnrollmentRequest.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        ).scalars()
    )
    return Page[EnrollmentRequestRead](
        items=[_serialize_enrollment_request(row, now) for row in rows],
        total=total or 0,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/enrollment-requests/{request_id}/approve",
    response_model=EnrollmentRequestRead,
    summary="Approve an enrolment request and issue its certificate (admin)",
)
async def approve_enrollment_request(
    request_id: uuid.UUID,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    _step_up: StepUpIdentity,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> EnrollmentRequestRead:
    """Certify the key in this request and create its endpoint.

    Approving is the moment the verification code matters: it identifies the key
    about to be certified, so an administrator who has matched it against the
    machine in front of them knows what they are admitting. A hostname cannot
    carry that assurance, which is why it is shown but never relied on.
    """
    request = await _owned_enrollment_request(session, request_id, admin)
    now = datetime.now(UTC)
    try:
        enrollment_requests.require_decidable(request, now)
    except enrollment_requests.EnrollmentRequestError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    probe_id = uuid.uuid4()
    ca = get_ca(settings)
    try:
        cert = ca.sign_csr(
            request.csr_pem.encode("utf-8"),
            common_name=str(probe_id),
            validity_days=settings.client_cert_validity_days,
        )
    except CertificateAuthorityError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    probe = Probe(
        id=probe_id,
        organization_id=request.organization_id,
        site_id=request.site_id,
        kind=request.probe_kind,
        name=_enrolled_probe_name_from_hostname(request.hostname),
        # Approving the request is the approval. Requiring a second one would ask
        # an administrator to make the same decision twice.
        status=ProbeStatus.ENROLLED,
        certificate_fingerprint=certificate_fingerprint(cert),
        certificate_serial=format(cert.serial_number, "x"),
        certificate_expires_at=cert.not_valid_after_utc,
        enrolled_at=now,
        approved_at=now,
    )
    session.add(probe)
    await session.flush()
    await networks_service.bind_probe_to_default_network(session, probe)

    request.status = EnrollmentRequestStatus.APPROVED
    request.decided_at = now
    request.decided_by = admin.id
    request.probe_id = probe_id
    # The requester collects this by polling; its CSR has served its purpose.
    request.certificate_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    request.csr_pem = ""
    await session.flush()

    record_audit(
        session,
        action="probe.enrollment_request_approved",
        actor=admin,
        organization_id=admin.organization_id,
        target_type="enrollment_request",
        target_id=request.id,
        source_ip=context.source_ip,
        user_agent=context.user_agent,
        request_id=context.request_id,
        metadata={
            "probe_id": str(probe_id),
            "verification_code": request.verification_code,
            "hostname": request.hostname,
        },
    )
    return _serialize_enrollment_request(request, now)


@router.post(
    "/enrollment-requests/{request_id}/deny",
    response_model=EnrollmentRequestRead,
    summary="Deny an enrolment request (admin)",
)
async def deny_enrollment_request(
    request_id: uuid.UUID,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> EnrollmentRequestRead:
    """Refuse a request and discard its key material."""
    request = await _owned_enrollment_request(session, request_id, admin)
    now = datetime.now(UTC)
    try:
        enrollment_requests.require_decidable(request, now)
    except enrollment_requests.EnrollmentRequestError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    enrollment_requests.mark_denied(request, decided_by=admin.id, now=now)
    await session.flush()
    record_audit(
        session,
        action="probe.enrollment_request_denied",
        actor=admin,
        organization_id=admin.organization_id,
        target_type="enrollment_request",
        target_id=request.id,
        source_ip=context.source_ip,
        user_agent=context.user_agent,
        request_id=context.request_id,
        metadata={"verification_code": request.verification_code},
    )
    return _serialize_enrollment_request(request, now)


async def _owned_enrollment_request(
    session: AsyncSession, request_id: uuid.UUID, admin: User
) -> EnrollmentRequest:
    request = await session.scalar(
        select(EnrollmentRequest).where(
            EnrollmentRequest.id == request_id,
            EnrollmentRequest.organization_id == admin.organization_id,
            site_scope_clause(admin, EnrollmentRequest.site_id, permission_key="scouts.manage"),
        )
    )
    if request is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Enrolment request not found"
        )
    return request


def _serialize_enrollment_request(
    request: EnrollmentRequest, now: datetime
) -> EnrollmentRequestRead:
    return EnrollmentRequestRead(
        id=request.id,
        site_id=request.site_id,
        status=enrollment_requests.request_status(request, now),
        probe_kind=request.probe_kind,
        verification_code=request.verification_code,
        public_key_fingerprint=request.public_key_fingerprint,
        hostname=request.hostname,
        source_ip=request.source_ip,
        expires_at=_utc(request.expires_at) or request.expires_at,
        created_at=_utc(request.created_at) or request.created_at,
        decided_at=_utc(request.decided_at),
        probe_id=request.probe_id,
    )


def _enrolled_probe_name_from_hostname(hostname: str | None) -> str:
    """Name the endpoint from its reported hostname, or a discriminator.

    Display metadata only. The endpoint's identity is the certified key; this is
    what an operator reads in a list.
    """
    cleaned = _UNSAFE_HOSTNAME_CHARS.sub("-", (hostname or "").strip()).strip("-._")[:255]
    return cleaned or f"agent-{secrets.token_hex(4)}"


# ---------------------------------------------------------------------------
# Probe-facing: enrollment (token-gated, no client cert yet)
# ---------------------------------------------------------------------------


@router.post(
    "/enroll",
    response_model=EnrollResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Enroll a probe using a one-time token and a CSR",
)
async def enroll_probe(
    payload: EnrollRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> EnrollResponse:
    """Consume an enrollment token and issue a client certificate for the probe."""
    invalid = HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired enrollment token"
    )
    token_hash = hash_token(payload.token)
    result = await session.execute(
        select(EnrollmentToken)
        .where(EnrollmentToken.token_hash == token_hash)
        # Serialize consumers of this token until the request transaction
        # commits. A concurrent enrollment then observes ``used_at`` and is
        # rejected instead of issuing a second Scout identity.
        .with_for_update()
    )
    token = result.scalar_one_or_none()
    now = datetime.now(UTC)

    if token is None:
        raise invalid
    if not token.is_redeemable(now):
        # Revoked, expired, or out of enrollments. The reason is audited but not
        # returned: the response stays a single opaque rejection so a caller
        # holding a guessed token learns nothing about why it failed.
        record_audit(
            session,
            action="probe.enroll_rejected_token_unusable",
            actor_type=ActorType.SYSTEM,
            organization_id=token.organization_id,
            target_type="enrollment_token",
            target_id=token.id,
            source_ip=context.source_ip,
            request_id=context.request_id,
            metadata={"status": token_status(token, now).value},
        )
        await session.commit()
        raise invalid
    if payload.encryption_public_key_b64 is not None:
        try:
            encryption_public_key = base64.b64decode(
                payload.encryption_public_key_b64, validate=True
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Scout credential-encryption public key is invalid",
            ) from exc
        if len(encryption_public_key) != 32:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Scout credential-encryption public key must be 32 raw bytes",
            )

    # Assign the probe's identity server-side and sign its CSR into a client cert.
    probe_id = uuid.uuid4()
    ca = get_ca(settings)
    try:
        cert = ca.sign_csr(
            payload.csr_pem.encode("utf-8"),
            common_name=str(probe_id),
            validity_days=settings.client_cert_validity_days,
        )
    except CertificateAuthorityError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    fingerprint = certificate_fingerprint(cert)
    cert_expires = cert.not_valid_after_utc

    # The internal single-host local Scout is auto-approved on enrollment; every
    # other probe is pending until an administrator approves it. Either way the
    # probe has no approved network scope until one is explicitly authorized.
    probe = Probe(
        id=probe_id,
        organization_id=token.organization_id,
        site_id=token.site_id,
        # The kind is fixed by the token the administrator minted, never chosen by
        # the enrolling endpoint, so an installer cannot ask to become a
        # network-scoped Scout.
        kind=token.probe_kind,
        name=_enrolled_probe_name(token, payload.hostname),
        description=token.description,
        status=ProbeStatus.ENROLLED if token.auto_approve else ProbeStatus.PENDING_ENROLLMENT,
        certificate_fingerprint=fingerprint,
        certificate_serial=format(cert.serial_number, "x"),
        certificate_expires_at=cert_expires,
        enrolled_at=now,
        approved_at=now if token.auto_approve else None,
        encryption_public_key_b64=payload.encryption_public_key_b64,
    )
    session.add(probe)

    token.used_at = token.used_at or now
    token.last_used_at = now
    token.used_by_probe_id = probe_id
    # Incremented under the row lock taken above, so concurrent redemptions of a
    # capped token cannot both observe the same count and overshoot it.
    token.enrollment_count += 1
    await session.flush()

    # Bind to the site's default network (if any) so ranges added to the site via
    # the /scopes convenience reach this probe's policy.
    await networks_service.bind_probe_to_default_network(session, probe)

    record_audit(
        session,
        action="probe.enrolled",
        actor_type=ActorType.PROBE,
        actor_id=probe_id,
        organization_id=token.organization_id,
        target_type="probe",
        target_id=probe_id,
        source_ip=context.source_ip,
        request_id=context.request_id,
        metadata={"site_id": str(token.site_id), "fingerprint": fingerprint},
    )

    return EnrollResponse(
        probe_id=probe_id,
        site_id=token.site_id,
        certificate_pem=cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
        ca_certificate_pem=ca.cert_pem.decode("utf-8"),
        certificate_fingerprint=fingerprint,
        certificate_expires_at=cert_expires,
        signing_public_key_b64=get_signer().public_key_raw_b64,
    )


# ---------------------------------------------------------------------------
# Admin: probe management
# ---------------------------------------------------------------------------


async def _get_owned_probe(
    session: AsyncSession,
    probe_id: uuid.UUID,
    current_user: User,
    *,
    permission_key: str,
) -> Probe:
    probe = await session.scalar(
        select(Probe).where(
            Probe.id == probe_id,
            Probe.organization_id == current_user.organization_id,
            site_scope_clause(current_user, Probe.site_id, permission_key=permission_key),
        )
    )
    if probe is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Probe not found")
    return probe


@router.get("", response_model=Page[ProbeRead], summary="List probes")
async def list_probes(
    current_user: Annotated[User, Depends(require_permission("scouts.read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    site_id: Annotated[uuid.UUID | None, Query(description="Filter by site")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[ProbeRead]:
    """List probes in the caller's authorized organization/site scopes."""
    filters = [
        Probe.organization_id == current_user.organization_id,
        site_scope_clause(current_user, Probe.site_id, permission_key="scouts.read"),
    ]
    if site_id is not None:
        filters.append(Probe.site_id == site_id)
    total = await session.scalar(select(func.count()).select_from(Probe).where(*filters))
    result = await session.execute(
        select(Probe).where(*filters).order_by(Probe.created_at.asc()).limit(limit).offset(offset)
    )
    probes = result.scalars().all()
    return Page[ProbeRead](
        items=[
            serialize_probe(p, offline_after_seconds=settings.probe_offline_after_seconds)
            for p in probes
        ],
        total=total or 0,
        limit=limit,
        offset=offset,
    )


@router.get("/{probe_id}", response_model=ProbeRead, summary="Get a probe")
async def get_probe(
    probe_id: uuid.UUID,
    current_user: Annotated[User, Depends(require_permission("scouts.read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ProbeRead:
    probe = await _get_owned_probe(session, probe_id, current_user, permission_key="scouts.read")
    return serialize_probe(probe, offline_after_seconds=settings.probe_offline_after_seconds)


@router.patch("/{probe_id}", response_model=ProbeRead, summary="Rename or edit a probe (admin)")
async def update_probe(
    probe_id: uuid.UUID,
    payload: ProbeUpdate,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> ProbeRead:
    """Update an appliance's editable fields (name, description). Administrator only."""
    probe = await _get_owned_probe(session, probe_id, admin, permission_key="scouts.manage")
    changed: dict[str, str] = {}
    if payload.name is not None and payload.name != probe.name:
        changed["name"] = payload.name
        probe.name = payload.name
    if payload.description is not None and payload.description != probe.description:
        changed["description"] = payload.description
        probe.description = payload.description
    if changed:
        record_audit(
            session,
            action="probe.updated",
            actor=admin,
            organization_id=admin.organization_id,
            target_type="probe",
            target_id=probe.id,
            source_ip=context.source_ip,
            user_agent=context.user_agent,
            request_id=context.request_id,
            metadata={"fields": ",".join(changed.keys())},
        )
        await session.flush()
    return serialize_probe(probe, offline_after_seconds=settings.probe_offline_after_seconds)


async def _lifecycle_transition(
    *,
    probe: Probe,
    new_status: ProbeStatus,
    admin: User,
    session: AsyncSession,
    settings: Settings,
    context: RequestContext,
    action: str,
    timestamp_field: str,
) -> ProbeRead:
    now = datetime.now(UTC)
    probe.status = new_status
    setattr(probe, timestamp_field, now)
    await session.flush()
    record_audit(
        session,
        action=action,
        actor=admin,
        organization_id=admin.organization_id,
        target_type="probe",
        target_id=probe.id,
        source_ip=context.source_ip,
        user_agent=context.user_agent,
        request_id=context.request_id,
        metadata={"fingerprint": probe.certificate_fingerprint},
    )
    return serialize_probe(probe, offline_after_seconds=settings.probe_offline_after_seconds)


@router.post("/{probe_id}/approve", response_model=ProbeRead, summary="Approve a probe")
async def approve_probe(
    probe_id: uuid.UUID,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    _step_up: StepUpIdentity,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> ProbeRead:
    """Approve a pending probe, moving it to the ``enrolled`` (active) state."""
    probe = await _get_owned_probe(session, probe_id, admin, permission_key="scouts.manage")
    if probe.status not in (ProbeStatus.PENDING_ENROLLMENT, ProbeStatus.DISABLED):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot approve a probe in state '{probe.status.value}'",
        )
    return await _lifecycle_transition(
        probe=probe,
        new_status=ProbeStatus.ENROLLED,
        admin=admin,
        session=session,
        settings=settings,
        context=context,
        action="probe.approved",
        timestamp_field="approved_at",
    )


@router.post("/{probe_id}/revoke", response_model=ProbeRead, summary="Revoke a probe")
async def revoke_probe(
    probe_id: uuid.UUID,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    _step_up: StepUpIdentity,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> ProbeRead:
    """Revoke a probe's certificate; it can no longer heartbeat or poll jobs."""
    probe = await _get_owned_probe(session, probe_id, admin, permission_key="scouts.manage")
    return await _lifecycle_transition(
        probe=probe,
        new_status=ProbeStatus.REVOKED,
        admin=admin,
        session=session,
        settings=settings,
        context=context,
        action="probe.revoked",
        timestamp_field="revoked_at",
    )


@router.post(
    "/{probe_id}/pentest",
    response_model=ProbeRead,
    summary="Enable or disable controlled-pentest execution on a scout",
)
async def set_pentest_enabled(
    probe_id: uuid.UUID,
    payload: PentestToggle,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    _step_up: StepUpIdentity,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> ProbeRead:
    """Opt a scout in or out of controlled-pentest execution. Only an enabled
    scout's signed policy permits the controlled_pentest mode, so a disabled scout
    fails closed on any pentest job (even from a compromised orchestrator). Bumps
    no scope, but the policy hash changes so the scout re-syncs."""
    probe = await _get_owned_probe(session, probe_id, admin, permission_key="scouts.manage")
    probe.pentest_enabled = payload.enabled
    record_audit(
        session,
        action="probe.pentest_" + ("enabled" if payload.enabled else "disabled"),
        actor=admin,
        organization_id=admin.organization_id,
        target_type="probe",
        target_id=probe.id,
        source_ip=context.source_ip,
        user_agent=context.user_agent,
        request_id=context.request_id,
    )
    await session.flush()
    return serialize_probe(probe, offline_after_seconds=settings.probe_offline_after_seconds)


@router.post(
    "/{probe_id}/credentialed-scans",
    response_model=ProbeRead,
    summary="Enable or disable authenticated inventory on a Scout",
)
async def set_credentialed_scans_enabled(
    probe_id: uuid.UUID,
    payload: CredentialedScanToggle,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    _step_up: StepUpIdentity,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> ProbeRead:
    probe = await _get_owned_probe(session, probe_id, admin, permission_key="scouts.manage")
    if payload.enabled and not probe.encryption_public_key_b64:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Scout must re-enroll with an X25519 encryption key before credential delivery",
        )
    probe.credentialed_scans_enabled = payload.enabled
    await session.flush()
    record_audit(
        session,
        action="probe.credentialed_scans_changed",
        actor=admin,
        organization_id=admin.organization_id,
        target_type="probe",
        target_id=probe.id,
        source_ip=context.source_ip,
        user_agent=context.user_agent,
        request_id=context.request_id,
        metadata={"enabled": payload.enabled},
    )
    return serialize_probe(probe, offline_after_seconds=settings.probe_offline_after_seconds)


@router.post("/{probe_id}/disable", response_model=ProbeRead, summary="Disable a probe")
async def disable_probe(
    probe_id: uuid.UUID,
    admin: Annotated[User, Depends(require_permission("scouts.manage"))],
    _step_up: StepUpIdentity,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    context: Annotated[RequestContext, Depends(get_request_context)],
) -> ProbeRead:
    """Temporarily disable a probe (reversible via approve)."""
    probe = await _get_owned_probe(session, probe_id, admin, permission_key="scouts.manage")
    return await _lifecycle_transition(
        probe=probe,
        new_status=ProbeStatus.DISABLED,
        admin=admin,
        session=session,
        settings=settings,
        context=context,
        action="probe.disabled",
        timestamp_field="disabled_at",
    )


# ---------------------------------------------------------------------------
# Probe-facing: heartbeat and job polling (client-cert authenticated)
# ---------------------------------------------------------------------------


def _certificate_status(probe: Probe, now: datetime) -> CertificateStatus:
    status_str = "unknown"
    expires = probe.certificate_expires_at
    if expires is not None:
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        status_str = "expiring_soon" if (expires - now) < _CERT_EXPIRING_SOON else "ok"
    return CertificateStatus(
        fingerprint=probe.certificate_fingerprint,
        expires_at=probe.certificate_expires_at,
        status=status_str,
    )


@router.post("/self-revoke", summary="Probe self-revocation (reset)")
async def self_revoke(
    probe: CurrentProbe,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, str]:
    """A probe revokes its own identity, used by ``vulnascout reset``. After this the
    certificate can no longer heartbeat, poll jobs, or upload results — the old
    identity is dead centrally even if the local key survived on disk."""
    if probe.status != ProbeStatus.REVOKED:
        probe.status = ProbeStatus.REVOKED
        probe.revoked_at = datetime.now(UTC)
        session.add(probe)
        record_audit(
            session,
            action="probe.self_revoked",
            actor_type=ActorType.PROBE,
            organization_id=probe.organization_id,
            target_type="probe",
            target_id=probe.id,
            metadata={"probe_id": str(probe.id)},
        )
        await session.commit()
    return {"status": "revoked", "probe_id": str(probe.id)}


@router.post(
    "/{probe_id}/heartbeat",
    response_model=HeartbeatResponse,
    summary="Probe heartbeat",
)
async def heartbeat(
    probe_id: uuid.UUID,
    payload: HeartbeatRequest,
    probe: CurrentProbe,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> HeartbeatResponse:
    """Record a probe heartbeat and return server directives.

    The path ``probe_id`` must match the certificate-authenticated probe.
    """
    if probe.id != probe_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Certificate does not match the requested probe",
        )

    now = datetime.now(UTC)
    probe.last_seen_at = now
    if payload.agent_version is not None:
        probe.agent_version = payload.agent_version
    if payload.hostname is not None:
        probe.hostname = payload.hostname
    if payload.operating_system is not None:
        probe.operating_system = payload.operating_system
    if payload.architecture is not None:
        probe.architecture = payload.architecture
    if payload.capabilities:
        probe.capabilities_json = payload.capabilities
    if payload.health:
        probe.health_json = payload.health
    if payload.policy_hash is not None:
        probe.policy_hash = payload.policy_hash
    await session.flush()

    # Opportunistically reap stale jobs org-wide so a dead scout's work (and any
    # workflow waiting on it) doesn't hang. Cheap, indexed, and self-healing.
    await reaper.reap_stale_jobs(session, settings, organization_id=probe.organization_id)

    # Advertise the current policy so the probe can detect a stale local policy.
    policy_payload = await build_policy_document(session, probe, settings)
    current_hash = document_hash(policy_payload)
    policy_status = PolicyStatus(
        version=policy_payload["policy_version"],
        hash=current_hash,
        update_available=payload.policy_hash != current_hash,
    )

    # Jobs the probe should stop (cancellation requested while still active).
    cancel_result = await session.execute(
        select(ScanJob.id).where(
            ScanJob.probe_id == probe.id,
            ScanJob.cancel_requested_at.is_not(None),
            ScanJob.status.in_([JobStatus.OFFERED, JobStatus.ACCEPTED, JobStatus.RUNNING]),
        )
    )
    cancellations = [row[0] for row in cancel_result.all()]
    pending = await session.scalar(
        select(func.count())
        .select_from(ScanJob)
        .where(ScanJob.probe_id == probe.id, ScanJob.status == JobStatus.QUEUED)
    )

    return HeartbeatResponse(
        server_time=now,
        probe_status=probe.status,
        certificate=_certificate_status(probe, now),
        policy=policy_status,
        agent_update=None,
        pending_job_count=pending or 0,
        cancellations=cancellations,
        heartbeat_interval_seconds=_HEARTBEAT_INTERVAL_SECONDS,
    )


@router.get(
    "/{probe_id}/policy",
    summary="Fetch the signed local policy",
)
async def get_policy(
    probe_id: uuid.UUID,
    probe: CurrentProbe,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, object]:
    """Return the probe's signed local policy document (client-cert authenticated)."""
    if probe.id != probe_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Certificate does not match the requested probe",
        )
    payload = await build_policy_document(session, probe, settings)
    return get_signer().sign_document(payload)


@router.post(
    "/{probe_id}/jobs/next",
    response_model=None,
    summary="Poll for the next job",
)
async def poll_next_job(
    probe_id: uuid.UUID,
    probe: CurrentProbe,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Response:
    """Return the next signed job envelope for the probe, or 204 when none.

    Revoked or disabled probes are rejected by certificate authentication before
    reaching here, satisfying "a revoked probe cannot poll jobs".
    """
    if probe.id != probe_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Certificate does not match the requested probe",
        )

    now = datetime.now(UTC)
    await _reclaim_expired_attempts(session, probe, now)
    result = await session.execute(
        select(ScanJob)
        .where(
            ScanJob.probe_id == probe.id,
            ScanJob.status == JobStatus.QUEUED,
            ScanJob.cancel_requested_at.is_(None),
        )
        .order_by(ScanJob.created_at.asc())
        .limit(32)
        .with_for_update(skip_locked=True)
    )
    for job in result.scalars():
        expires = job.expires_at if job.expires_at.tzinfo else job.expires_at.replace(tzinfo=UTC)
        not_before = job.not_before if job.not_before.tzinfo else job.not_before.replace(tzinfo=UTC)
        if expires <= now:
            job.status = JobStatus.EXPIRED
            job.finished_at = now
            continue
        if not_before > now:
            continue  # not yet eligible; leave queued
        if "schema_version" not in job.envelope_json:
            # Rolling-upgrade bridge for jobs queued before the v1 wire
            # contract became explicit. Re-sign only work that has never been
            # offered; historical/active envelopes remain immutable.
            unsigned = dict(job.envelope_json)
            unsigned.pop("signature", None)
            unsigned["schema_version"] = 1
            unsigned["profile_version"] = 1
            job.envelope_json = get_signer().sign_document(unsigned)
        job.status = JobStatus.OFFERED
        job.offered_at = now
        previous_fence = await session.scalar(
            select(func.max(ScanJobAttempt.fencing_token)).where(
                ScanJobAttempt.scan_job_id == job.id
            )
        )
        fencing_token = (previous_fence or 0) + 1
        attempt = ScanJobAttempt(
            scan_job_id=job.id,
            probe_id=probe.id,
            attempt_number=fencing_token,
            fencing_token=fencing_token,
            lease_id=uuid.uuid4(),
            status="offered",
            offered_at=now,
            lease_expires_at=now + _JOB_LEASE_DURATION,
        )
        session.add(attempt)
        await session.flush()
        pentest_session = await session.scalar(
            select(PentestSession).where(PentestSession.scan_job_id == job.id)
        )
        if pentest_session is not None:
            pentest_session.scan_job_attempt_id = attempt.id
            pentest_session.authorization_snapshot_json = {
                **pentest_session.authorization_snapshot_json,
                "scan_job_attempt_id": str(attempt.id),
                "fencing_token": attempt.fencing_token,
            }
        return JSONResponse(content=job.envelope_json, headers=_attempt_response_headers(attempt))

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{probe_id}/jobs/{job_id}/lease",
    response_model=None,
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Renew an active job-attempt lease",
)
async def renew_job_lease(
    probe_id: uuid.UUID,
    job_id: uuid.UUID,
    probe: CurrentProbe,
    session: Annotated[AsyncSession, Depends(get_session)],
    attempt_id: Annotated[str | None, Header(alias="X-Vulna-Attempt-ID", max_length=36)] = None,
    lease_id: Annotated[str | None, Header(alias="X-Vulna-Lease-ID", max_length=36)] = None,
    fencing_token: Annotated[
        str | None, Header(alias="X-Vulna-Fencing-Token", max_length=20)
    ] = None,
) -> Response:
    if probe.id != probe_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Certificate does not match the requested probe",
        )
    job = await session.get(ScanJob, job_id)
    if job is None or job.probe_id != probe.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    now = datetime.now(UTC)
    attempt = await _require_current_attempt(
        session,
        job=job,
        probe=probe,
        attempt_id=attempt_id,
        lease_id=lease_id,
        fencing_token=fencing_token,
        now=now,
    )
    if job.cancel_requested_at is not None:
        # A non-success response is the cancellation signal consumed by current
        # Scouts. They stop the worker and report the attempt as cancelled; the
        # existing attempt headers remain valid for that terminal report.
        return Response(status_code=status.HTTP_409_CONFLICT)
    attempt.last_renewed_at = now
    attempt.lease_expires_at = now + _JOB_LEASE_DURATION
    return Response(
        status_code=status.HTTP_204_NO_CONTENT,
        headers={"X-Vulna-Lease-Expires-At": attempt.lease_expires_at.isoformat()},
    )


@router.post(
    "/{probe_id}/jobs/{job_id}/status",
    response_model=None,
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Report job status",
)
async def report_job_status(
    probe_id: uuid.UUID,
    job_id: uuid.UUID,
    payload: JobStatusUpdate,
    probe: CurrentProbe,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    attempt_id: Annotated[str | None, Header(alias="X-Vulna-Attempt-ID", max_length=36)] = None,
    lease_id: Annotated[str | None, Header(alias="X-Vulna-Lease-ID", max_length=36)] = None,
    fencing_token: Annotated[
        str | None, Header(alias="X-Vulna-Fencing-Token", max_length=20)
    ] = None,
) -> Response:
    """A probe reports progress/outcome for a job it was offered."""
    if probe.id != probe_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Certificate does not match the requested probe",
        )
    job = await session.get(ScanJob, job_id)
    if job is None or job.probe_id != probe.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    now = datetime.now(UTC)
    attempt = await _require_current_attempt(
        session,
        job=job,
        probe=probe,
        attempt_id=attempt_id,
        lease_id=lease_id,
        fencing_token=fencing_token,
        now=now,
        allow_terminal=True,
    )
    terminal_statuses = {
        JobStatus.COMPLETED,
        JobStatus.FAILED,
        JobStatus.CANCELLED,
        JobStatus.EXPIRED,
        JobStatus.REJECTED_BY_PROBE,
    }
    if job.status in terminal_statuses:
        if payload.status == job.status or (
            job.status == JobStatus.EXPIRED and payload.status in terminal_statuses
        ):
            # A server-side timeout can race the Scout's own terminal report.
            # Keep the already-published EXPIRED outcome, but acknowledge any
            # late terminal status so the Scout can release its local job slot.
            return Response(status_code=status.HTTP_204_NO_CONTENT)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A terminal scan job cannot return to an active state",
        )

    allowed_attempt_transitions = {
        "offered": {"accepted", "rejected_by_probe"},
        "accepted": {"accepted", "running", "failed", "cancelled", "rejected_by_probe"},
        "running": {"running", "completed", "failed", "cancelled", "rejected_by_probe"},
    }
    requested_status = payload.status.value
    if requested_status not in allowed_attempt_transitions.get(attempt.status, set()):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Invalid job-attempt transition from {attempt.status} to {requested_status}",
        )
    if payload.progress is not None:
        try:
            apply_progress(job, payload.progress, now)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    job.status = payload.status
    attempt.status = requested_status
    if requested_status in _ACTIVE_ATTEMPT_STATUSES:
        attempt.last_renewed_at = now
        attempt.lease_expires_at = now + _JOB_LEASE_DURATION
    if payload.status == JobStatus.ACCEPTED:
        job.accepted_at = now
        attempt.accepted_at = attempt.accepted_at or now
    elif payload.status == JobStatus.RUNNING:
        job.started_at = job.started_at or now
        attempt.started_at = attempt.started_at or now
    elif payload.status in (
        JobStatus.COMPLETED,
        JobStatus.FAILED,
        JobStatus.CANCELLED,
        JobStatus.REJECTED_BY_PROBE,
    ):
        job.finished_at = now
        attempt.finished_at = now
        job.estimated_completion_at = None
        if payload.status == JobStatus.COMPLETED:
            job.progress_percent = 100
            job.last_progress_at = now
        if payload.error_code is not None:
            job.error_code = sanitize_label(payload.error_code)
        if payload.error_message is not None:
            job.error_message = sanitize_failure_message(payload.error_message)
        if payload.summary is not None:
            job.summary_json = payload.summary
        if payload.status in (
            JobStatus.FAILED,
            JobStatus.CANCELLED,
            JobStatus.REJECTED_BY_PROBE,
        ):
            job.failure_log_json = build_failure_log(
                payload.failure_details,
                now=now,
                fallback_code=job.error_code,
                fallback_message=job.error_message,
            )
            record_audit(
                session,
                action="job.failure_recorded",
                actor_type=ActorType.PROBE,
                actor_id=probe.id,
                organization_id=job.organization_id,
                target_type="scan_job",
                target_id=job.id,
                metadata={
                    "error_code": job.error_code,
                    "diagnostic_entries": len(job.failure_log_json),
                },
            )
        usage_rows = list(
            (
                await session.execute(
                    select(CredentialUsageAudit).where(CredentialUsageAudit.scan_job_id == job.id)
                )
            ).scalars()
        )
        usage_status = (
            CredentialUsageStatus.SUCCEEDED
            if payload.status == JobStatus.COMPLETED
            else CredentialUsageStatus.FAILED
        )
        for usage in usage_rows:
            usage.status = usage_status
            if payload.error_code is not None:
                usage.detail = payload.error_code
        tests = list(
            (
                await session.execute(
                    select(CredentialTest).where(CredentialTest.scan_job_id == job.id)
                )
            ).scalars()
        )
        for credential_test in tests:
            credential_test.status = (
                CredentialTestStatus.SUCCEEDED
                if payload.status == JobStatus.COMPLETED
                else CredentialTestStatus.FAILED
            )
            credential_test.message = payload.error_code
            credential_test.finished_at = now
        await _emit_scan_event(session, job, payload.status)
        # A workflow's scan job finished: advance its stage and chain the next.
        await workflow_dispatch.on_scan_job_terminal(session, settings, job, payload.status)
        # A controlled-pentest job finished: close out its session (evidence is
        # minimized again server-side; cleanup state follows the teardown guarantee).
        if job.mode == JobMode.CONTROLLED_PENTEST:
            await pentest_service.complete_session_for_job(
                session,
                job=job,
                job_status=payload.status,
                evidence=payload.summary,
                now=now,
            )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def _emit_scan_event(session: AsyncSession, job: ScanJob, job_status: JobStatus) -> None:
    """Best-effort: queue a scan_completed/scan_failed notification. A notification
    problem must never block the job-status update, so this never raises."""
    mapping = {
        JobStatus.COMPLETED: (EventType.SCAN_COMPLETED, "info", "Scan completed"),
        JobStatus.FAILED: (EventType.SCAN_FAILED, "high", "Scan failed"),
    }
    if job_status not in mapping:
        return
    event_type, severity, title = mapping[job_status]
    # Notifications are never allowed to block a scan status update.
    with contextlib.suppress(Exception):
        await emit_event(
            session,
            job.organization_id,
            NotificationEvent(
                type=event_type,
                title=title,
                summary=f"{title} for a scan on this site.",
                severity=severity,
                site_id=str(job.site_id),
                object_type="job",
                object_id=str(job.id),
                data={"error_code": job.error_code or ""},
            ),
        )


@router.post(
    "/{probe_id}/jobs/{job_id}/results",
    response_model=ResultIngestSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Upload raw scanner results",
)
async def upload_job_results(
    probe_id: uuid.UUID,
    job_id: uuid.UUID,
    request: Request,
    response: Response,
    probe: CurrentProbe,
    session: Annotated[AsyncSession, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings)],
    stage: Annotated[str, Query(max_length=64)] = "discovery",
    scanner: Annotated[str, Query(max_length=64)] = "nmap",
    complete: Annotated[bool, Query()] = False,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key", max_length=64)] = None,
    attempt_id: Annotated[str | None, Header(alias="X-Vulna-Attempt-ID", max_length=36)] = None,
    lease_id: Annotated[str | None, Header(alias="X-Vulna-Lease-ID", max_length=36)] = None,
    fencing_token: Annotated[
        str | None, Header(alias="X-Vulna-Fencing-Token", max_length=20)
    ] = None,
) -> ResultIngestSummary:
    """Ingest a probe's raw scanner output for a job.

    Nmap XML becomes assets/services; Nuclei JSONL and testssl.sh JSON become
    normalized findings. Raw output is retained verbatim and parsed defensively.

    A Scout on an intermittent link may re-upload a result after a lost
    acknowledgement. Every upload therefore requires a stable ``Idempotency-Key``;
    processed keys are recorded per job and repeats are no-ops. The reported
    stage/scanner pair must also be present in the signed workflow, binding raw
    evidence to the exact work the Scout was authorized to perform.
    """
    if probe.id != probe_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Certificate does not match the requested probe",
        )
    job = await session.get(ScanJob, job_id)
    if job is None or job.probe_id != probe.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    now = datetime.now(UTC)
    attempt = await _require_current_attempt(
        session,
        job=job,
        probe=probe,
        attempt_id=attempt_id,
        lease_id=lease_id,
        fencing_token=fencing_token,
        now=now,
        allow_terminal=True,
    )
    if attempt.status not in {"accepted", "running", *_TERMINAL_ATTEMPT_STATUSES}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Results cannot be uploaded before the job attempt is accepted",
        )

    expected_stage = any(
        value.get("stage") == stage and value.get("plugin") == scanner
        for value in (job.workflow_json or [])
    )
    if not expected_stage:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Result stage and scanner do not match the signed job workflow",
        )
    # Bound the request before reading it. A versioned JSON envelope carries a
    # base64 payload and therefore receives only the corresponding 4/3 overhead.
    envelope_request = request.headers.get("content-type", "").split(";", 1)[0].strip() == (
        _RESULT_ENVELOPE_CONTENT_TYPE
    )
    request_limit = _MAX_RESULT_ENVELOPE_BYTES if envelope_request else _MAX_RESULT_BYTES
    content_length = request.headers.get("content-length")
    if (
        content_length is not None
        and content_length.isdigit()
        and int(content_length) > request_limit
    ):
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Result upload too large"
        )
    body = await request.body()
    if len(body) > request_limit:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Result upload too large"
        )

    if envelope_request:
        try:
            envelope = ResultUploadEnvelope.model_validate_json(body)
            raw = base64.b64decode(envelope.payload, validate=True)
        except (ValueError, TypeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Result envelope is invalid",
            ) from exc
        if (
            envelope.job_id != job.id
            or envelope.probe_id != probe.id
            or envelope.stage != stage
            or envelope.scanner != scanner
            or envelope.complete != complete
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Result envelope identity does not match its authenticated upload",
            )
        expected_format = _RESULT_FORMATS_BY_SCANNER.get(scanner)
        if expected_format is None or envelope.result_format != expected_format:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Result envelope format does not match its scanner",
            )
        if len(raw) != envelope.byte_length or len(raw) > _MAX_RESULT_BYTES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Result envelope byte length is invalid",
            )
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if digest != envelope.content_hash:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Result envelope content hash does not match its payload",
            )
        body = raw

    # Current Scouts must explicitly bind their versioned envelope to the same
    # stable key they will reuse after a lost acknowledgement. For rolling
    # compatibility with raw-body Scouts, the server derives that exact key
    # instead of permitting a non-idempotent upload.
    if not idempotency_key:
        if envelope_request:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Versioned result uploads require an Idempotency-Key",
            )
        idempotency_key = _result_idempotency_key(job.id, stage, scanner, body, complete=complete)
    elif envelope_request and idempotency_key != _result_idempotency_key(
        job.id, stage, scanner, body, complete=complete
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Result Idempotency-Key does not match the authenticated envelope",
        )

    already = await session.scalar(
        select(ProbeResultUpload.id).where(
            ProbeResultUpload.scan_job_id == job.id,
            ProbeResultUpload.idempotency_key == idempotency_key,
        )
    )
    if already is not None:
        response.status_code = status.HTTP_200_OK
        return ResultIngestSummary(duplicate=True)

    if complete:
        await finalize_scanner_verification(session, job=job, scanner=scanner, now=now)
        session.add(
            ProbeResultUpload(
                scan_job_id=job.id,
                scan_job_attempt_id=attempt.id,
                idempotency_key=idempotency_key,
            )
        )
        return ResultIngestSummary()

    try:
        if scanner == "nmap":
            nmap_summary = await ingest_nmap_result(
                session,
                job=job,
                xml_bytes=body,
                probe_id=probe.id,
                stage=stage,
                scanner=scanner,
                master_key=settings.master_key,
            )
            result = ResultIngestSummary(
                hosts_seen=nmap_summary.hosts_seen,
                assets_created=nmap_summary.assets_created,
                assets_updated=nmap_summary.assets_updated,
                services_upserted=nmap_summary.services_upserted,
                change_events=nmap_summary.change_events,
            )
        elif scanner in ("nuclei", "testssl", "zap"):
            store_scan_artifact(
                session,
                job=job,
                probe_id=probe.id,
                stage=stage,
                scanner=scanner,
                raw=body,
                content_type="application/json",
                master_key=settings.master_key,
            )
            if scanner == "nuclei":
                parsed = parse_nuclei_jsonl(body)
            elif scanner == "testssl":
                parsed = parse_testssl_json(body)
            else:
                parsed = parse_zap_json(body)
            fsummary = await ingest_findings(session, job=job, parsed=parsed, now=now)
            result = ResultIngestSummary(
                findings_seen=fsummary.findings_seen,
                findings_created=fsummary.findings_created,
                findings_updated=fsummary.findings_updated,
                findings_reopened=fsummary.findings_reopened,
                change_events=fsummary.change_events,
            )
        elif scanner == "metasploit":
            # Controlled-pentest exploit output: retain the raw artifact (encrypted)
            # and record the minimized loot + cleanup_verified flag onto the session,
            # which is where they must land — the terminal status summary carries only
            # stage counts.
            store_scan_artifact(
                session,
                job=job,
                probe_id=probe.id,
                stage=stage,
                scanner=scanner,
                raw=body,
                content_type="application/json",
                master_key=settings.master_key,
            )
            try:
                output = json.loads(body)
            except (json.JSONDecodeError, ValueError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="metasploit result is not valid JSON",
                ) from exc
            if isinstance(output, dict):
                await pentest_service.record_pentest_result(session, job=job, output=output)
            result = ResultIngestSummary()
        elif scanner in _INVENTORY_SOURCES_BY_SCANNER:
            if job.asset_id is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Inventory result does not match the signed job",
                )
            if scanner == "windows_inventory":
                # A local collector holds no credential, so there is no protocol
                # to match. What must hold instead is that the endpoint really is
                # an agent: only an agent's signed policy permits this plugin, and
                # requiring the kind here means a Scout cannot claim local
                # inventory it could not have collected.
                if probe.kind is not ProbeKind.AGENT:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail="Local inventory can only be reported by a VulnaAgent",
                    )
            elif scanner.removesuffix("_inventory") not in job.credential_protocols_json:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Inventory result does not match the signed authenticated job",
                )
            inventory = await ingest_inventory(
                session,
                job=job,
                raw=body,
                source=_INVENTORY_SOURCES_BY_SCANNER[scanner],
                now=now,
            )
            # Correlation re-queries the inventory, and this session runs with
            # autoflush disabled, so without an explicit flush a package just
            # marked removed still reads as installed — it would be re-reported
            # and never resolve.
            await session.flush()
            # Inventory only becomes useful once it is correlated: without this the
            # packages are recorded and nothing is ever reported about them. Run it
            # here so every collector — local or credentialed — produces findings
            # by the same rules.
            correlation = await correlate_asset_software(
                session,
                organization_id=job.organization_id,
                asset_id=job.asset_id,
            )
            # The operating system is correlated from the same observation. An
            # unpatched OS is usually the most exposed thing on an endpoint, and it
            # is not a package, so it would otherwise go unreported.
            os_findings = await correlate_operating_system(
                session,
                name=inventory.operating_system_name,
                version=inventory.operating_system_version,
            )
            findings = await ingest_findings(
                session, job=job, parsed=correlation.findings + os_findings, now=now
            )
            # An inventory upload is a complete census of this asset, so anything
            # previously reported and not re-observed has been patched or removed.
            # Without this, findings are created once and never close.
            resolved = await resolve_unobserved_inventory_findings(
                session,
                job=job,
                asset_id=job.asset_id,
                scanner=SOFTWARE_SCANNER_NAME,
                seen_keys=findings.seen_keys,
                now=now,
            )
            result = ResultIngestSummary(
                packages_seen=inventory.packages_seen,
                packages_added=inventory.packages_added,
                packages_updated=inventory.packages_updated,
                packages_removed=inventory.packages_removed,
                findings_seen=findings.findings_seen,
                findings_created=findings.findings_created,
                findings_updated=findings.findings_updated,
                findings_resolved=resolved,
                change_events=findings.change_events,
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Unsupported scanner '{scanner}'",
            )
    except (NmapParseError, SoftwareInventoryError, TestsslParseError, ZapParseError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    if job.started_at is None:
        job.started_at = now
    session.add(
        ProbeResultUpload(
            scan_job_id=job.id,
            scan_job_attempt_id=attempt.id,
            idempotency_key=idempotency_key,
        )
    )
    return result
