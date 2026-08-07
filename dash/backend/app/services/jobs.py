"""Scan-job creation: target validation, envelope building, and signing.

The orchestrator validates targets against the probe's approved scopes as
defense in depth (the probe independently enforces its signed local policy too),
builds the job envelope (build plan Section 11.3), and signs it with Ed25519.
The exact signed envelope is stored verbatim so delivery is byte-identical to
what was signed.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.asset import Asset, AssetIdentifier
from app.models.credential import CredentialUsageAudit
from app.models.enums import (
    AssetType,
    CredentialProtocol,
    CredentialUsageStatus,
    IdentifierType,
    JobMode,
    JobStatus,
    ProbeKind,
    WebScanProfile,
)
from app.models.network import Network, NetworkScout
from app.models.network_scope import NetworkScope
from app.models.probe import Probe
from app.models.scan_job import ScanJob
from app.services import credentials as credential_service
from app.services import presets as preset_service
from app.services.policy import (
    AGENT_SELF_TARGET,
    TARGET_MODE_SELF,
    build_policy_document,
)
from app.services.scopes import ScopeValidationError, normalize_cidr
from app.services.signing import get_signer


async def _job_site_id(
    session: AsyncSession, probe: Probe, network_id: uuid.UUID | None
) -> uuid.UUID:
    """The site a job's discovered assets belong to. For a network-targeted job
    that is the network's site (which may differ from the scout's own site when a
    scout scans another site's network across an SD-WAN), else the scout's site."""
    if network_id is not None:
        net = await session.get(Network, network_id)
        if net is not None:
            return net.site_id
    return probe.site_id


_SUPPORTED_MODES = {JobMode.VULNERABILITY_ASSESSMENT}
_AUTO_ZAP_MAX_DURATION_MINUTES = 10
_AUTO_ZAP_MAX_REQUESTS_PER_SECOND = 10


def _nmap_stage_config(preset: preset_service.Preset) -> dict[str, Any]:
    """Typed, signed discovery tuning for the selected safe preset."""
    if preset.key == "quick":
        return {
            "port_profile": "quick",
            "timing": 4,
            "max_retries": 1,
            "host_timeout": "5m",
            "max_duration_seconds": 30 * 60,
        }
    if preset.key == "fragile":
        return {
            "port_profile": "standard",
            "timing": 3,
            "max_retries": 2,
            "host_timeout": "15m",
            "max_duration_seconds": 3 * 60 * 60,
        }
    config: dict[str, Any] = {
        "port_profile": "standard",
        "timing": 4,
        "max_retries": 1,
        "host_timeout": "5m",
        "max_duration_seconds": 60 * 60 if preset.key == "standard" else 90 * 60,
    }
    if preset.key == "standard" and preset.version >= 3:
        config["discovery_strategy"] = "responsive_hosts"
    return config


def _workflow_for_preset(
    preset: preset_service.Preset, limits: dict[str, Any]
) -> list[dict[str, Any]]:
    """Translate product-stage keys into the concrete Scout workflow."""
    selected = set(preset.stage_keys)
    workflow: list[dict[str, Any]] = []
    # TLS and automatic passive-web stages need fresh Nmap endpoints even when a
    # preset is described in product terms as "web/TLS only".
    if selected.intersection({"discovery", "service_detection", "tls", "web_passive"}):
        workflow.append(
            {
                "stage": "discovery",
                "plugin": "nmap",
                "config": _nmap_stage_config(preset),
            }
        )
    if "vuln" in selected:
        workflow.append({"stage": "vulnerability", "plugin": "nuclei", "config": {}})
    if "tls" in selected:
        workflow.append({"stage": "tls", "plugin": "testssl", "config": {}})
    if "web_passive" in selected:
        workflow.append(
            _build_web_stage(
                WebScanProfile.PASSIVE_BASELINE,
                [],
                limits,
                auto_discover=True,
            )
        )
    return workflow


def _validate_web_start_urls(start_urls: list[str], approved: list[str]) -> list[str]:
    """Validate ZAP start URLs. Each must be an http(s) URL; an IP-literal host
    must fall within an approved scope (defense in depth — the probe enforces
    scope too)."""
    validated: list[str] = []
    for raw in start_urls:
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise JobValidationError(f"Invalid web start URL '{raw}'")
        host = parts.hostname
        try:
            ipaddress.ip_address(host)
        except ValueError as exc:
            raise JobValidationError(
                "Web start URLs must use an IP-literal host; DNS names are disabled"
            ) from exc
        if not _target_within_approved(host, approved):
            raise JobValidationError(f"Web start URL host '{host}' is outside the approved scope")
        validated.append(raw)
    return validated


def _build_web_stage(
    profile: WebScanProfile,
    start_urls: list[str],
    limits: dict[str, Any],
    *,
    auto_discover: bool = False,
) -> dict[str, Any]:
    duration_s = int(limits.get("max_duration_seconds", 600) or 600)
    rps = int(limits.get("max_packets_per_second", 10) or 10)
    duration_minutes = max(1, duration_s // 60)
    max_rps = 20
    if auto_discover:
        duration_minutes = min(duration_minutes, _AUTO_ZAP_MAX_DURATION_MINUTES)
        max_rps = _AUTO_ZAP_MAX_REQUESTS_PER_SECOND
    config: dict[str, Any] = {
        "profile": profile.value,
        "max_duration_minutes": duration_minutes,
        "requests_per_second": min(max(1, rps), max_rps),
    }
    if auto_discover:
        config["auto_discover"] = True
    else:
        config["start_urls"] = start_urls
    return {
        "stage": "web",
        "plugin": "zap",
        "config": config,
    }


class JobValidationError(ValueError):
    """Raised when a job request is invalid or out of scope."""


async def _validate_network_job(
    session: AsyncSession, probe: Probe, network_id: uuid.UUID
) -> list[str]:
    """Validate a network-targeted job and return that network's enabled ranges.

    This check belongs in the job service so API, scheduler, and workflow callers
    cannot accidentally create a site-wide job while claiming network semantics.
    """
    network = await session.get(Network, network_id)
    if network is None or network.organization_id != probe.organization_id:
        raise JobValidationError("Network not found")
    if not network.enabled:
        raise JobValidationError("The network is disabled")

    binding = (
        await session.execute(
            select(NetworkScout.id).where(
                NetworkScout.network_id == network_id,
                NetworkScout.probe_id == probe.id,
            )
        )
    ).scalar_one_or_none()
    if binding is None:
        raise JobValidationError("The probe is not bound to this network")

    active = (
        await session.execute(
            select(ScanJob.id)
            .where(
                ScanJob.network_id == network_id,
                ScanJob.status.in_(
                    (JobStatus.QUEUED, JobStatus.OFFERED, JobStatus.ACCEPTED, JobStatus.RUNNING)
                ),
            )
            .limit(1)
        )
    ).first()
    if active is not None:
        raise JobValidationError("the network is already under test")

    ranges = list(
        (
            await session.execute(
                select(NetworkScope.cidr).where(
                    NetworkScope.network_id == network_id,
                    NetworkScope.enabled.is_(True),
                )
            )
        ).scalars()
    )
    if not ranges:
        raise JobValidationError("The network has no enabled ranges")
    return ranges


async def _persist_job(session: AsyncSession, job: ScanJob) -> ScanJob:
    """Insert a job inside a SAVEPOINT so the partial-unique "one active job per
    network" index turns a lost race into a clean ``JobValidationError`` instead of
    an IntegrityError that poisons the surrounding transaction. The app-level check
    (``network_has_active_job``) handles the common case; this closes the race
    window between that check and the insert without rolling back the caller's other
    work (e.g. a scheduler sweep processing many schedules in one transaction)."""
    try:
        async with session.begin_nested():
            session.add(job)
            await session.flush()
    except IntegrityError as exc:
        if job.network_id is not None:
            raise JobValidationError("the network is already under test") from exc
        raise
    return job


def _target_within_approved(target: str, approved: list[str]) -> bool:
    """Return whether a target (IP or CIDR) is fully contained in an approved CIDR."""
    try:
        net = normalize_cidr(target)
    except ScopeValidationError:
        return False
    for cidr in approved:
        try:
            approved_net = normalize_cidr(cidr)
        except ScopeValidationError:
            continue
        if net.version != approved_net.version:
            continue
        if net.subnet_of(approved_net):  # type: ignore[arg-type]
            return True
    return False


def _validate_targets(
    targets: list[str],
    approved: list[str],
    *,
    denied: list[str] | None = None,
    allow_public: bool,
) -> list[str]:
    if not targets:
        raise JobValidationError("At least one target is required")
    normalized: list[str] = []
    for target in targets:
        try:
            net = normalize_cidr(target)
        except ScopeValidationError as exc:
            raise JobValidationError(str(exc)) from exc
        if not allow_public and not net.is_private:
            raise JobValidationError(f"Target {target} is a public address")
        if not _target_within_approved(target, approved):
            raise JobValidationError(f"Target {target} is outside the approved scope")
        for denied_cidr in denied or []:
            try:
                denied_net = normalize_cidr(denied_cidr)
            except ScopeValidationError:
                continue
            if net.version == denied_net.version and net.overlaps(denied_net):
                raise JobValidationError(f"Target {target} overlaps denied scope {denied_cidr}")
        normalized.append(str(net))
    return normalized


def _count_hosts(targets: list[str]) -> int:
    """Total addresses spanned by the targets (a bare IP counts as one host)."""
    total = 0
    for target in targets:
        try:
            total += normalize_cidr(target).num_addresses
        except ScopeValidationError:
            continue
    return total


def _enforce_host_limit(targets: list[str], limits: dict[str, Any]) -> None:
    """Reject a job whose targets span more hosts than the policy permits.

    The limit is carried in the signed policy and independently re-checked by the
    probe; enforcing it here stops an oversized job from being created and signed
    in the first place.
    """
    max_hosts = int(limits.get("max_hosts", 0) or 0)
    if max_hosts <= 0:
        return
    requested = _count_hosts(targets)
    if requested > max_hosts:
        raise JobValidationError(
            f"Job spans {requested} hosts, exceeding the scope limit of {max_hosts}"
        )


def build_job_envelope(
    *,
    job_id: uuid.UUID,
    probe: Probe,
    mode: JobMode,
    targets: list[str],
    workflow: list[dict[str, Any]],
    limits: dict[str, Any],
    policy_version: int,
    not_before: datetime,
    expires_at: datetime,
    credential_envelope: dict[str, str] | None = None,
    profile_version: int = 1,
) -> dict[str, Any]:
    """Build the unsigned job envelope payload (build plan Section 11.3)."""
    envelope: dict[str, Any] = {
        "schema_version": 1,
        "job_id": str(job_id),
        "probe_id": str(probe.id),
        "site_id": str(probe.site_id),
        "mode": mode.value,
        "profile_version": profile_version,
        "policy_version": policy_version,
        "not_before": not_before.isoformat(),
        "expires_at": expires_at.isoformat(),
        "targets": targets,
        "workflow": workflow,
        "limits": limits,
    }
    if credential_envelope is not None:
        envelope["credential_envelope"] = credential_envelope
    return envelope


async def create_scan_job(
    session: AsyncSession,
    probe: Probe,
    settings: Settings,
    *,
    targets: list[str],
    mode: JobMode,
    created_by: uuid.UUID | None,
    not_before: datetime | None = None,
    expires_at: datetime | None = None,
    web_profile: WebScanProfile | None = None,
    web_start_urls: list[str] | None = None,
    verifies_finding_ids: list[str] | None = None,
    stages: list[str] | None = None,
    network_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
    authenticated_protocols: list[CredentialProtocol] | None = None,
    preset_key: str | None = None,
    preset_version: int | None = None,
    include_default_workflow: bool = True,
) -> ScanJob:
    """Validate, build, sign, and persist a scan job for a probe (status queued).

    ``stages`` restricts the job to a subset of the default workflow stages (by
    stage name, e.g. ``["discovery"]``) so a caller — the full-spectrum workflow —
    can dispatch one scanner at a time; ``None`` includes them all.
    """
    if mode not in _SUPPORTED_MODES:
        raise JobValidationError(f"Mode '{mode.value}' is not supported yet")
    if web_profile == WebScanProfile.LIMITED_ACTIVE and not probe.pentest_enabled:
        raise JobValidationError(
            "Active ZAP is not enabled on this Scout; an administrator must enable pentesting"
        )

    if probe.kind is ProbeKind.AGENT:
        # Refused explicitly rather than left to fail on the empty-scope check
        # below, so the reason is unambiguous: a network assessment is not a
        # thing an agent is ever authorized to perform.
        raise JobValidationError(
            "This endpoint is a VulnaAgent and cannot run network assessments; "
            "use an inventory job instead"
        )

    policy = await build_policy_document(session, probe, settings)
    approved = list(policy["approved_cidrs"])
    if not approved:
        raise JobValidationError("The probe has no approved scopes; approve a scope first")

    if network_id is not None:
        network_approved = await _validate_network_job(session, probe, network_id)
        policy_approved = set(approved)
        approved = [cidr for cidr in network_approved if cidr in policy_approved]
        if not approved:
            raise JobValidationError("The selected Scout is not permitted to use this network")

    normalized_targets = _validate_targets(
        targets,
        approved,
        denied=list(policy.get("denied_cidrs", [])),
        allow_public=bool(policy["allow_public_addresses"]),
    )
    _enforce_host_limit(normalized_targets, policy["limits"])
    limits = dict(policy["limits"])
    try:
        preset = preset_service.get_preset(preset_key or "standard", preset_version)
    except preset_service.PresetError as exc:
        raise JobValidationError(str(exc)) from exc
    tuning = preset_service.recommend_tuning(
        preset,
        cpu_count=int((probe.health_json or {}).get("cpu_count", 2) or 2),
        memory_bytes=int((probe.health_json or {}).get("memory_mb", 0) or 0) * (1 << 20),
        max_pps=int(limits["max_packets_per_second"]),
        max_concurrency=int(limits["max_parallel_hosts"]),
    )
    limits["max_packets_per_second"] = tuning.packets_per_second
    limits["max_parallel_hosts"] = tuning.concurrency

    protocols = list(dict.fromkeys(authenticated_protocols or []))
    asset: Asset | None = None
    resolved_credentials: list[credential_service.ResolvedCredential] = []
    if protocols:
        if not probe.credentialed_scans_enabled:
            raise JobValidationError(
                "Credentialed scans are not enabled on this Scout; an administrator must opt it in"
            )
        if not probe.encryption_public_key_b64:
            raise JobValidationError(
                "Scout has no credential-encryption key; re-enroll it before credentialed scans"
            )
        if asset_id is None:
            raise JobValidationError("asset_id is required for authenticated inventory")
        asset = await session.scalar(
            select(Asset).where(
                Asset.id == asset_id,
                Asset.organization_id == probe.organization_id,
            )
        )
        if asset is None:
            raise JobValidationError("Authenticated inventory asset was not found")
        job_site_id = await _job_site_id(session, probe, network_id)
        if asset.site_id != job_site_id:
            raise JobValidationError("Authenticated inventory asset is outside the job site")
        if len(normalized_targets) != 1 or normalize_cidr(normalized_targets[0]).num_addresses != 1:
            raise JobValidationError("Authenticated inventory requires exactly one host target")
        target_ip = str(normalize_cidr(normalized_targets[0]).network_address)
        owns_ip = await session.scalar(
            select(AssetIdentifier.id).where(
                AssetIdentifier.asset_id == asset.id,
                AssetIdentifier.identifier_type == IdentifierType.IP_ADDRESS,
                AssetIdentifier.identifier_value == target_ip,
            )
        )
        if owns_ip is None:
            raise JobValidationError("Authenticated inventory target is not an IP of the asset")
        try:
            resolved_credentials = await credential_service.resolve_required_credentials(
                session,
                asset,
                protocols,
                network_id=network_id,
                preset_key=preset_key,
            )
        except credential_service.CredentialResolutionError as exc:
            raise JobValidationError(str(exc)) from exc

    workflow = _workflow_for_preset(preset, limits) if include_default_workflow else []
    if web_profile is not None:
        if not web_start_urls:
            raise JobValidationError("An explicit web assessment requires at least one start URL")
        validated_urls = _validate_web_start_urls(web_start_urls, approved)
        workflow = [stage for stage in workflow if stage["stage"] != "web"]
        workflow.append(_build_web_stage(web_profile, validated_urls, limits))
    if stages is not None:
        wanted = set(stages)
        workflow = [s for s in workflow if s["stage"] in wanted]
        if not workflow:
            raise JobValidationError(f"No known scanner stages in {stages}")
    for protocol in protocols:
        workflow.append(
            {
                "stage": "inventory",
                "plugin": f"{protocol.value}_inventory",
                "config": {
                    "asset_id": str(asset_id),
                    "protocol": protocol.value,
                    "read_only": True,
                },
            }
        )

    # The local policy carries the largest duration permitted for this scope.
    # Sign the smaller, preset- and scanner-aware budget for this specific job.
    # Nuclei needs materially more time than discovery because its work scales
    # with discovered services and thousands of templates, not addresses alone.
    limits["max_duration_seconds"] = min(
        int(limits["max_duration_seconds"]),
        preset_service.duration_limit_seconds(
            preset,
            _count_hosts(normalized_targets),
            scanners={
                str(stage.get("plugin", ""))
                for stage in workflow
                if stage.get("plugin")
            },
        ),
    )

    now = datetime.now(UTC)
    start = not_before or now
    default_window_seconds = max(
        settings.job_default_ttl_minutes * 60,
        int(limits["max_duration_seconds"]) + 60 * 60,
    )
    end = expires_at or (start + timedelta(seconds=default_window_seconds))
    if end <= start:
        raise JobValidationError("expires_at must be after not_before")

    job_id = uuid.uuid4()
    credential_envelope: dict[str, str] | None = None
    if resolved_credentials:
        master_secret = settings.require_secret_key()
        plaintext = [
            (
                item,
                credential_service.decrypt_resolved_secret(item, master_secret=master_secret),
            )
            for item in resolved_credentials
        ]
        credential_envelope = credential_service.build_scout_credential_envelope(
            job_id=job_id,
            probe_id=probe.id,
            probe_public_key_b64=probe.encryption_public_key_b64 or "",
            expires_at=end.isoformat(),
            credentials=plaintext,
        )
    envelope = build_job_envelope(
        job_id=job_id,
        probe=probe,
        mode=mode,
        targets=normalized_targets,
        workflow=workflow,
        limits=limits,
        policy_version=int(policy["policy_version"]),
        not_before=start,
        expires_at=end,
        credential_envelope=credential_envelope,
        profile_version=preset.version,
    )
    signed = get_signer().sign_document(envelope)

    job = ScanJob(
        id=job_id,
        organization_id=probe.organization_id,
        site_id=await _job_site_id(session, probe, network_id),
        probe_id=probe.id,
        network_id=network_id,
        asset_id=asset_id,
        mode=mode,
        status=JobStatus.QUEUED,
        requested_targets_json=normalized_targets,
        workflow_json=workflow,
        limits_json=limits,
        policy_version=int(policy["policy_version"]),
        envelope_json=signed,
        job_signature=signed["signature"],
        not_before=start,
        expires_at=end,
        created_by=created_by,
        verifies_finding_ids_json=list(verifies_finding_ids or []),
        credential_protocols_json=[protocol.value for protocol in protocols],
    )
    await _persist_job(session, job)
    if asset is not None:
        for item in resolved_credentials:
            if item.record is None or item.version is None:
                raise JobValidationError("credential resolution changed while creating the job")
            session.add(
                CredentialUsageAudit(
                    organization_id=job.organization_id,
                    credential_id=item.record.id,
                    secret_version_id=item.version.id,
                    asset_id=asset.id,
                    probe_id=probe.id,
                    scan_job_id=job.id,
                    protocol=item.protocol,
                    status=CredentialUsageStatus.ENCRYPTED_FOR_JOB,
                )
            )
    return job


# The single stage a VulnaAgent inventory job carries. The plugin name must match
# the endpoint's registered collector and the agent policy's allowlist, and the
# stage/plugin pair is what binds the uploaded result to authorized work.
AGENT_INVENTORY_STAGE = "inventory"
AGENT_INVENTORY_PLUGIN = "windows_inventory"


async def resolve_agent_asset(session: AsyncSession, probe: Probe, *, now: datetime) -> Asset:
    """Return the asset representing an agent's own host, creating it if needed.

    An agent is installed on exactly one machine, so its asset is not something an
    operator should have to nominate — on a freshly imaged host there is nothing to
    nominate yet, because no discovery has ever seen it.

    The asset is keyed by an ``agent_id`` identifier carrying the probe id. That
    identifier type is weighted as a strong unique match by reconciliation, so when
    discovery later finds the same machine by IP or MAC the two converge on one
    asset instead of producing a duplicate.
    """
    existing = await session.scalar(
        select(Asset)
        .join(AssetIdentifier, AssetIdentifier.asset_id == Asset.id)
        .where(
            Asset.organization_id == probe.organization_id,
            AssetIdentifier.identifier_type == IdentifierType.AGENT_ID,
            AssetIdentifier.identifier_value == str(probe.id),
        )
    )
    if existing is not None:
        return existing

    asset = Asset(
        organization_id=probe.organization_id,
        site_id=probe.site_id,
        # The probe name is the agent's reported hostname for any fleet-enrolled
        # endpoint, which is the most recognizable label available here.
        canonical_name=probe.name,
        asset_type=AssetType.WORKSTATION,
        # An agent reports on itself, so its identity is not inferred.
        identity_confidence=100,
        first_seen_at=now,
        last_seen_at=now,
    )
    session.add(asset)
    await session.flush()
    session.add(
        AssetIdentifier(
            asset_id=asset.id,
            identifier_type=IdentifierType.AGENT_ID,
            identifier_value=str(probe.id),
            confidence=100,
            first_seen_at=now,
            last_seen_at=now,
        )
    )
    await session.flush()
    return asset


async def create_agent_inventory_job(
    session: AsyncSession,
    probe: Probe,
    settings: Settings,
    *,
    asset_id: uuid.UUID,
    created_by: uuid.UUID | None,
    not_before: datetime | None = None,
    expires_at: datetime | None = None,
) -> ScanJob:
    """Validate, build, sign, and persist a self-scoped inventory job for an agent.

    Deliberately separate from :func:`create_scan_job` rather than a branch inside
    it. The two job shapes share no validation: there is no scope to check, no
    preset to resolve, no host count to bound, and no credential to deliver. A
    separate function means the agent path cannot inherit network-scan behavior by
    accident, and the network path cannot acquire a scope bypass.
    """
    if probe.kind is not ProbeKind.AGENT:
        raise JobValidationError("Inventory jobs can only be dispatched to a VulnaAgent")

    policy = await build_policy_document(session, probe, settings)
    # Defensive: the agent policy builder is the only thing that produces this
    # mode, but a job must never be signed for a self target under a policy that
    # authorizes network ranges.
    if policy.get("target_mode") != TARGET_MODE_SELF:
        raise JobValidationError("The endpoint's policy does not authorize a self-scoped job")

    asset = await session.scalar(
        select(Asset).where(
            Asset.id == asset_id,
            Asset.organization_id == probe.organization_id,
            Asset.site_id == probe.site_id,
        )
    )
    if asset is None:
        raise JobValidationError("The inventory asset does not exist at this endpoint's site")

    now = datetime.now(UTC)
    start = not_before or now
    end = expires_at or (start + timedelta(seconds=int(policy["limits"]["max_duration_seconds"])))
    if end <= start:
        raise JobValidationError("Job expiry must be after its start time")

    job_id = uuid.uuid4()
    workflow: list[dict[str, Any]] = [
        {"stage": AGENT_INVENTORY_STAGE, "plugin": AGENT_INVENTORY_PLUGIN, "config": {}}
    ]
    limits = dict(policy["limits"])
    envelope = build_job_envelope(
        job_id=job_id,
        probe=probe,
        mode=JobMode.VULNERABILITY_ASSESSMENT,
        targets=[AGENT_SELF_TARGET],
        workflow=workflow,
        limits=limits,
        policy_version=int(policy["policy_version"]),
        not_before=start,
        expires_at=end,
    )
    signed = get_signer().sign_document(envelope)

    job = ScanJob(
        id=job_id,
        organization_id=probe.organization_id,
        site_id=probe.site_id,
        probe_id=probe.id,
        # No network_id: an agent job is not "a test of a network", so it must not
        # take part in the one-active-job-per-network exclusion.
        network_id=None,
        asset_id=asset.id,
        mode=JobMode.VULNERABILITY_ASSESSMENT,
        status=JobStatus.QUEUED,
        requested_targets_json=[AGENT_SELF_TARGET],
        workflow_json=workflow,
        limits_json=limits,
        policy_version=int(policy["policy_version"]),
        envelope_json=signed,
        job_signature=signed["signature"],
        not_before=start,
        expires_at=end,
        created_by=created_by,
        # An agent reads local state as a local process; no credential is ever
        # resolved, encrypted, or delivered for these jobs.
        credential_protocols_json=[],
    )
    await _persist_job(session, job)
    return job


async def create_pentest_job(
    session: AsyncSession,
    probe: Probe,
    settings: Settings,
    *,
    target: str,
    module: str,
    payload: str | None,
    options: dict[str, Any],
    max_session_seconds: int,
    expires_at: datetime,
    created_by: uuid.UUID | None,
    network_id: uuid.UUID | None = None,
) -> ScanJob:
    """Build, sign, and persist a controlled-pentest job: one authorized module
    against one in-scope target, time-boxed. The scout re-verifies the module and
    scope locally before running (fail-closed)."""
    policy = await build_policy_document(session, probe, settings)
    approved = list(policy["approved_cidrs"])
    try:
        normalized = str(normalize_cidr(target))
    except ScopeValidationError as exc:
        raise JobValidationError(str(exc)) from exc
    if not _target_within_approved(normalized, approved):
        raise JobValidationError(f"Target {target} is outside the scout's approved scope")

    now = datetime.now(UTC)
    job_id = uuid.uuid4()
    workflow = [
        {
            "stage": "exploit",
            "plugin": "metasploit",
            "config": {
                "module": module,
                "payload": payload,
                "options": dict(options or {}),
                "max_session_seconds": max_session_seconds,
            },
        }
    ]
    limits = {"max_session_seconds": max_session_seconds}
    envelope = build_job_envelope(
        job_id=job_id,
        probe=probe,
        mode=JobMode.CONTROLLED_PENTEST,
        targets=[normalized],
        workflow=workflow,
        limits=limits,
        policy_version=int(policy["policy_version"]),
        not_before=now,
        expires_at=expires_at,
    )
    signed = get_signer().sign_document(envelope)
    job = ScanJob(
        id=job_id,
        organization_id=probe.organization_id,
        site_id=await _job_site_id(session, probe, network_id),
        probe_id=probe.id,
        network_id=network_id,
        mode=JobMode.CONTROLLED_PENTEST,
        status=JobStatus.QUEUED,
        requested_targets_json=[normalized],
        workflow_json=workflow,
        limits_json=limits,
        policy_version=int(policy["policy_version"]),
        envelope_json=signed,
        job_signature=signed["signature"],
        not_before=now,
        expires_at=expires_at,
        created_by=created_by,
    )
    return await _persist_job(session, job)
