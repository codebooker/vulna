"""End-to-end: a VulnaAgent's local inventory upload becomes correlated findings."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from app.core.config import get_settings
from app.models.asset import Asset, AssetIdentifier
from app.models.cve import CveProductIndex, CveRecord
from app.models.enums import (
    AssetType,
    FindingStatus,
    FindingType,
    IdentifierType,
    ProbeKind,
    ProbeStatus,
    Severity,
    SoftwareInventorySource,
)
from app.models.finding import Finding
from app.models.organization import Organization
from app.models.probe import Probe
from app.models.site import Site
from app.models.software import SoftwareInventoryItem
from app.services.jobs import create_agent_inventory_job
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from tests.conftest import probe_cert_headers, start_job_attempt

# The reported build 10.0.22631.3737 falls inside this affected range.
WINDOWS_RANGE = {
    "vulnerable": True,
    "criteria": "cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:*:*",
    "versionStartIncluding": "10.0.22631.0",
    "versionEndExcluding": "10.0.22631.4000",
}

# Chrome 120.0.x before .200 is affected; the payload below reports .109.
CHROME_RANGE = {
    "vulnerable": True,
    "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
    "versionStartIncluding": "120.0.0.0",
    "versionEndExcluding": "120.0.6099.200",
}

AGENT_PAYLOAD = {
    "operating_system": {"name": "Windows 11 Pro 23H2", "version": "10.0.22631.3737"},
    "packages": [
        {
            "name": "Google Chrome",
            "package_key": "google chrome",
            "version": "120.0.6099.109",
            "architecture": "x64",
            "publisher": "Google LLC",
            "product_key": "google chrome",
            "install_date": "2024-01-15",
        },
        {
            "name": "Contoso Timesheet Helper",
            "package_key": "contoso timesheet helper",
            "version": "4.2",
            "architecture": "x64",
            "publisher": "Contoso Ltd",
        },
    ],
}


async def _agent_topology(
    session: AsyncSession, organization: Organization
) -> tuple[Probe, Asset]:
    site = Site(
        organization_id=organization.id,
        name="Endpoints",
        code=f"EP-{uuid.uuid4().hex[:6]}",
        timezone="UTC",
    )
    session.add(site)
    await session.flush()
    now = datetime.now(UTC)
    agent = Probe(
        organization_id=organization.id,
        site_id=site.id,
        kind=ProbeKind.AGENT,
        name="laptop-4471",
        status=ProbeStatus.ENROLLED,
        certificate_fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
        capabilities_json=["windows_inventory"],
        enrolled_at=now,
        approved_at=now,
    )
    asset = Asset(
        organization_id=organization.id,
        site_id=site.id,
        canonical_name="laptop-4471",
        asset_type=AssetType.WORKSTATION,
    )
    session.add_all([agent, asset])
    await session.flush()
    return agent, asset


async def _seed_chrome_cve(session: AsyncSession) -> None:
    session.add(
        CveRecord(
            cve_id="CVE-2024-0519",
            cpe_matches_json=[CHROME_RANGE],
            cvss_v3_json={"baseScore": 8.8},
            description="Out of bounds memory access in V8",
        )
    )
    session.add(CveProductIndex(product="chrome", cve_id="CVE-2024-0519"))
    session.add(
        CveRecord(
            cve_id="CVE-2024-21338",
            cpe_matches_json=[WINDOWS_RANGE],
            cvss_v3_json={"baseScore": 7.8},
            description="Windows AppLocker driver elevation of privilege",
        )
    )
    session.add(CveProductIndex(product="windows_11_23h2", cve_id="CVE-2024-21338"))
    await session.flush()


async def test_agent_inventory_upload_materializes_packages_and_findings(
    client: AsyncClient,
    admin_headers: dict[str, str],
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    agent, asset = await _agent_topology(db_session, organization)
    await _seed_chrome_cve(db_session)
    job = await create_agent_inventory_job(
        db_session, agent, get_settings(), asset_id=asset.id, created_by=None
    )
    await db_session.commit()

    offered_job_id, attempt_headers = await start_job_attempt(
        client, str(agent.id), agent.certificate_fingerprint
    )
    assert offered_job_id == str(job.id)

    upload = await client.post(
        f"/api/v1/probes/{agent.id}/jobs/{job.id}/results"
        "?stage=inventory&scanner=windows_inventory",
        headers={**probe_cert_headers(agent.certificate_fingerprint), **attempt_headers},
        content=json.dumps(AGENT_PAYLOAD),
    )

    assert upload.status_code == 201, upload.text
    body = upload.json()
    assert body["packages_added"] == 2
    # One from the vulnerable package, one from the unpatched OS build. The
    # unresolvable package contributes nothing.
    assert body["findings_created"] == 2

    items = (
        await db_session.execute(
            select(SoftwareInventoryItem).where(SoftwareInventoryItem.asset_id == asset.id)
        )
    ).scalars().all()
    assert {item.source for item in items} == {SoftwareInventorySource.AGENT}

    findings = (
        await db_session.execute(select(Finding).where(Finding.asset_id == asset.id))
    ).scalars().all()
    by_cve = {f.cve_ids_json[0]: f for f in findings}
    assert set(by_cve) == {"CVE-2024-0519", "CVE-2024-21338"}

    package_finding = by_cve["CVE-2024-0519"]
    assert package_finding.finding_type is FindingType.VULNERABILITY
    assert package_finding.severity is Severity.HIGH
    assert package_finding.scanner_name == "software-correlation"
    # Asset-scoped: an installed package is not a reachable network service.
    assert package_finding.service_id is None
    assert package_finding.confidence == 90  # vendor-confirmed CPE match

    # An affected OS build is an unapplied security update, not a package issue.
    os_finding = by_cve["CVE-2024-21338"]
    assert os_finding.finding_type is FindingType.MISSING_PATCH
    assert os_finding.evidence_json["reported_build"] == "10.0.22631.3737"

    # The upload ran in the request's own session, so re-read this one's cached
    # copy of the asset before asserting on what the ingest wrote.
    await db_session.refresh(asset)
    assert asset.operating_system == "Windows 11 Pro 23H2 10.0.22631.3737"


async def test_a_scout_cannot_report_local_inventory(
    client: AsyncClient,
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    """Only an agent may claim inventory it collected locally.

    A Scout has no local collector, so a result claiming otherwise did not come
    from where it says it did.
    """
    agent, asset = await _agent_topology(db_session, organization)
    job = await create_agent_inventory_job(
        db_session, agent, get_settings(), asset_id=asset.id, created_by=None
    )
    # Flip the endpoint to a Scout after the job was signed for an agent.
    agent.kind = ProbeKind.SCOUT
    await db_session.commit()

    _, attempt_headers = await start_job_attempt(
        client, str(agent.id), agent.certificate_fingerprint
    )
    upload = await client.post(
        f"/api/v1/probes/{agent.id}/jobs/{job.id}/results"
        "?stage=inventory&scanner=windows_inventory",
        headers={**probe_cert_headers(agent.certificate_fingerprint), **attempt_headers},
        content=json.dumps(AGENT_PAYLOAD),
    )

    assert upload.status_code == 422, upload.text
    assert "VulnaAgent" in upload.text


async def test_dispatch_endpoint_creates_the_agents_asset_on_first_use(
    client: AsyncClient,
    admin_headers: dict[str, str],
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    """A freshly imaged host has no asset, so the endpoint has to make one.

    It is keyed by an agent_id identifier, which reconciliation weights as a strong
    unique match — so a later network discovery of the same machine converges on
    this asset instead of creating a duplicate.
    """
    agent, _ = await _agent_topology(db_session, organization)
    # Remove the fixture's asset so this starts from a genuinely bare host.
    for existing in (
        await db_session.execute(select(Asset).where(Asset.site_id == agent.site_id))
    ).scalars().all():
        await db_session.delete(existing)
    await db_session.commit()

    created = await client.post(
        "/api/v1/jobs/agent-inventory",
        json={"probe_id": str(agent.id)},
        headers=admin_headers,
    )

    assert created.status_code == 201, created.text
    job = created.json()
    assert job["requested_targets_json"] == ["127.0.0.1/32"]

    identifier = await db_session.scalar(
        select(AssetIdentifier).where(
            AssetIdentifier.identifier_type == IdentifierType.AGENT_ID,
            AssetIdentifier.identifier_value == str(agent.id),
        )
    )
    assert identifier is not None
    assert identifier.confidence == 100

    asset = await db_session.get(Asset, identifier.asset_id)
    assert asset is not None
    assert asset.canonical_name == "laptop-4471"
    assert asset.asset_type is AssetType.WORKSTATION


async def test_dispatch_endpoint_reuses_the_same_asset(
    client: AsyncClient,
    admin_headers: dict[str, str],
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    agent, _ = await _agent_topology(db_session, organization)
    await db_session.commit()

    first = await client.post(
        "/api/v1/jobs/agent-inventory",
        json={"probe_id": str(agent.id)},
        headers=admin_headers,
    )
    second = await client.post(
        "/api/v1/jobs/agent-inventory",
        json={"probe_id": str(agent.id)},
        headers=admin_headers,
    )

    assert first.status_code == 201, first.text
    assert second.status_code == 201, second.text
    # Repeated inventory runs describe one machine, not a new one each time.
    assert first.json()["asset_id"] == second.json()["asset_id"]


async def test_dispatch_endpoint_refuses_an_unapproved_endpoint(
    client: AsyncClient,
    admin_headers: dict[str, str],
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    agent, _ = await _agent_topology(db_session, organization)
    agent.status = ProbeStatus.PENDING_ENROLLMENT
    await db_session.commit()

    response = await client.post(
        "/api/v1/jobs/agent-inventory",
        json={"probe_id": str(agent.id)},
        headers=admin_headers,
    )

    assert response.status_code == 409, response.text


async def test_dispatch_endpoint_refuses_a_scout(
    client: AsyncClient,
    admin_headers: dict[str, str],
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    agent, _ = await _agent_topology(db_session, organization)
    agent.kind = ProbeKind.SCOUT
    await db_session.commit()

    response = await client.post(
        "/api/v1/jobs/agent-inventory",
        json={"probe_id": str(agent.id)},
        headers=admin_headers,
    )

    assert response.status_code == 422, response.text
    assert "VulnaAgent" in response.text


# ---------------------------------------------------------------------------
# Authorization: the dispatch endpoint gets the same gates as every other job route
# ---------------------------------------------------------------------------


async def test_dispatch_is_refused_in_demo_mode(
    client: AsyncClient,
    admin_headers: dict[str, str],
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    """Demo mode is read-only; it must not reach a real endpoint."""
    agent, _ = await _agent_topology(db_session, organization)
    organization.settings_json = {"demo_mode": True}
    flag_modified(organization, "settings_json")
    await db_session.commit()

    response = await client.post(
        "/api/v1/jobs/agent-inventory",
        json={"probe_id": str(agent.id)},
        headers=admin_headers,
    )

    assert response.status_code == 403, response.text
    assert "Demo mode" in response.text


async def test_pentest_approver_cannot_dispatch_inventory(
    client: AsyncClient,
    db_session: AsyncSession,
    organization: Organization,
    pentest_approver_headers: dict[str, str],
) -> None:
    """jobs.create alone is not enough to create ordinary work.

    A pentest approver holds jobs.create so it can request an active web
    assessment, and is deliberately blocked from creating ordinary scans. An
    inventory job produces findings just as a scan does, so the same bar applies.
    """
    agent, _ = await _agent_topology(db_session, organization)
    await db_session.commit()

    response = await client.post(
        "/api/v1/jobs/agent-inventory",
        json={"probe_id": str(agent.id)},
        headers=pentest_approver_headers,
    )

    assert response.status_code == 403, response.text
    assert "operator or administrator" in response.text


async def test_viewer_cannot_dispatch_inventory(
    client: AsyncClient,
    db_session: AsyncSession,
    organization: Organization,
    viewer_headers: dict[str, str],
) -> None:
    agent, _ = await _agent_topology(db_session, organization)
    await db_session.commit()

    response = await client.post(
        "/api/v1/jobs/agent-inventory",
        json={"probe_id": str(agent.id)},
        headers=viewer_headers,
    )

    assert response.status_code == 403, response.text


# ---------------------------------------------------------------------------
# Resolution: patching the software must close the finding
# ---------------------------------------------------------------------------


async def _upload(
    client: AsyncClient, agent: Probe, job_id: str, headers: dict[str, str], payload: dict
) -> dict:
    response = await client.post(
        f"/api/v1/probes/{agent.id}/jobs/{job_id}/results"
        "?stage=inventory&scanner=windows_inventory",
        headers=headers,
        content=json.dumps(payload),
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


async def test_patching_the_software_resolves_the_finding(
    client: AsyncClient,
    admin_headers: dict[str, str],
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    """The behaviour that makes findings trustworthy: they have to close.

    A finding created once and never resolved means a remediated host keeps
    reporting a vulnerability it no longer has, which is worse than not reporting
    it at all — the operator stops believing any of them.
    """
    agent, asset = await _agent_topology(db_session, organization)
    await _seed_chrome_cve(db_session)

    # First run: vulnerable Chrome, so a finding is created.
    first = await create_agent_inventory_job(
        db_session, agent, get_settings(), asset_id=asset.id, created_by=None
    )
    await db_session.commit()
    _, headers = await start_job_attempt(client, str(agent.id), agent.certificate_fingerprint)
    body = await _upload(client, agent, str(first.id), headers, AGENT_PAYLOAD)
    assert body["findings_created"] == 2  # the package and the OS

    finding = await db_session.scalar(
        select(Finding).where(
            Finding.asset_id == asset.id,
            Finding.finding_type == FindingType.VULNERABILITY,
        )
    )
    assert finding is not None
    assert finding.status is FindingStatus.NEW

    # Second run: Chrome patched past the affected range, OS unchanged.
    patched = json.loads(json.dumps(AGENT_PAYLOAD))
    patched["packages"][0]["version"] = "121.0.6167.85"
    second = await create_agent_inventory_job(
        db_session, agent, get_settings(), asset_id=asset.id, created_by=None
    )
    await db_session.commit()
    _, headers = await start_job_attempt(client, str(agent.id), agent.certificate_fingerprint)
    body = await _upload(client, agent, str(second.id), headers, patched)

    assert body["findings_resolved"] == 1, body

    db_session.expunge_all()
    refreshed = await db_session.get(Finding, finding.id)
    assert refreshed is not None
    assert refreshed.status is FindingStatus.RESOLVED
    assert refreshed.resolved_at is not None

    # The OS finding is untouched: that software was not patched.
    os_finding = await db_session.scalar(
        select(Finding).where(
            Finding.asset_id == asset.id,
            Finding.finding_type == FindingType.MISSING_PATCH,
        )
    )
    assert os_finding is not None
    assert os_finding.status is FindingStatus.NEW


async def test_uninstalling_the_software_resolves_the_finding(
    client: AsyncClient,
    admin_headers: dict[str, str],
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    """Removal is remediation too — the package is simply gone from the census."""
    agent, asset = await _agent_topology(db_session, organization)
    await _seed_chrome_cve(db_session)

    first = await create_agent_inventory_job(
        db_session, agent, get_settings(), asset_id=asset.id, created_by=None
    )
    await db_session.commit()
    _, headers = await start_job_attempt(client, str(agent.id), agent.certificate_fingerprint)
    created = await _upload(client, agent, str(first.id), headers, AGENT_PAYLOAD)
    assert created["findings_created"] == 2, created

    removed = json.loads(json.dumps(AGENT_PAYLOAD))
    removed["packages"] = [p for p in removed["packages"] if p["name"] != "Google Chrome"]
    second = await create_agent_inventory_job(
        db_session, agent, get_settings(), asset_id=asset.id, created_by=None
    )
    await db_session.commit()
    _, headers = await start_job_attempt(client, str(agent.id), agent.certificate_fingerprint)
    body = await _upload(client, agent, str(second.id), headers, removed)

    assert body["packages_removed"] == 1, body
    assert body["findings_resolved"] == 1, body


async def test_an_unchanged_host_resolves_nothing(
    client: AsyncClient,
    admin_headers: dict[str, str],
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    """A repeat census must not churn findings that are still true."""
    agent, asset = await _agent_topology(db_session, organization)
    await _seed_chrome_cve(db_session)

    for _ in range(2):
        job = await create_agent_inventory_job(
            db_session, agent, get_settings(), asset_id=asset.id, created_by=None
        )
        await db_session.commit()
        _, headers = await start_job_attempt(client, str(agent.id), agent.certificate_fingerprint)
        body = await _upload(client, agent, str(job.id), headers, AGENT_PAYLOAD)

    assert body["findings_resolved"] == 0, body
    assert body["findings_created"] == 0  # already known, not duplicated
