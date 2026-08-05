"""End-to-end: a VulnaAgent's local inventory upload becomes correlated findings."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from app.core.config import get_settings
from app.models.asset import Asset
from app.models.cve import CveProductIndex, CveRecord
from app.models.enums import (
    AssetType,
    FindingType,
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
