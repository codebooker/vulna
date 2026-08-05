"""VulnaAgent authority model: self-scoped policy, job shape, and scope isolation.

These are the guards that keep a fleet of host agents from becoming a distributed
network scanner. Each one asserts a *refusal*, so a regression here is a privilege
escalation rather than a cosmetic bug.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from app.core.config import get_settings
from app.models.asset import Asset
from app.models.enrollment_token import EnrollmentToken
from app.models.enums import (
    AssetType,
    JobMode,
    ProbeKind,
    ProbeStatus,
)
from app.models.network import Network, NetworkScout
from app.models.network_scope import NetworkScope
from app.models.organization import Organization
from app.models.probe import Probe
from app.models.site import Site
from app.services import networks as networks_service
from app.services.enrollment import generate_token
from app.services.jobs import (
    AGENT_INVENTORY_PLUGIN,
    AGENT_INVENTORY_STAGE,
    JobValidationError,
    create_agent_inventory_job,
    create_scan_job,
)
from app.services.policy import (
    AGENT_SELF_TARGET,
    TARGET_MODE_CIDR,
    TARGET_MODE_SELF,
    build_policy_document,
)
from app.services.signing import get_signer
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tests.conftest import generate_csr_pem


async def _site_with_default_network(
    session: AsyncSession, organization: Organization
) -> tuple[Site, Network]:
    site = Site(
        organization_id=organization.id,
        name="Branch",
        code=f"BR-{uuid.uuid4().hex[:6]}",
        timezone="UTC",
    )
    session.add(site)
    await session.flush()
    network = Network(
        organization_id=organization.id,
        site_id=site.id,
        name="Branch LAN",
        enabled=True,
        is_default=True,
    )
    session.add(network)
    await session.flush()
    session.add(
        NetworkScope(
            organization_id=organization.id,
            site_id=site.id,
            network_id=network.id,
            name="Branch range",
            cidr="10.7.0.0/24",
            enabled=True,
        )
    )
    await session.flush()
    return site, network


def _probe(site: Site, organization: Organization, kind: ProbeKind, name: str) -> Probe:
    now = datetime.now(UTC)
    return Probe(
        organization_id=organization.id,
        site_id=site.id,
        kind=kind,
        name=name,
        status=ProbeStatus.ENROLLED,
        certificate_fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
        enrolled_at=now,
        approved_at=now,
    )


async def _asset(session: AsyncSession, site: Site, organization: Organization) -> Asset:
    asset = Asset(
        organization_id=organization.id,
        site_id=site.id,
        canonical_name="laptop-4471",
        asset_type=AssetType.WORKSTATION,
    )
    session.add(asset)
    await session.flush()
    return asset


# ---------------------------------------------------------------------------
# Policy issuance
# ---------------------------------------------------------------------------


async def test_agent_policy_is_self_scoped_and_carries_no_ranges(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, network = await _site_with_default_network(db_session, organization)
    agent = _probe(site, organization, ProbeKind.AGENT, "laptop-4471")
    db_session.add(agent)
    await db_session.flush()
    # Even bound to a network carrying an approved range, an agent gets no scope.
    db_session.add(NetworkScout(network_id=network.id, probe_id=agent.id, is_primary=False))
    await db_session.flush()

    policy = await build_policy_document(db_session, agent, get_settings())

    assert policy["target_mode"] == TARGET_MODE_SELF
    assert policy["approved_cidrs"] == []
    assert policy["allow_public_addresses"] is False


async def test_agent_policy_withholds_every_scanner_and_credential_delivery(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, _ = await _site_with_default_network(db_session, organization)
    agent = _probe(site, organization, ProbeKind.AGENT, "laptop-4471")
    # Even with the operator opt-in flags set, an agent must not receive these.
    agent.pentest_enabled = True
    agent.credentialed_scans_enabled = True
    agent.encryption_public_key_b64 = "A" * 43
    db_session.add(agent)
    await db_session.flush()

    policy = await build_policy_document(db_session, agent, get_settings())

    assert policy["allowed_plugins"] == ["windows_inventory"]
    for scanner in ("nmap", "nuclei", "testssl", "zap", "metasploit"):
        assert scanner not in policy["allowed_plugins"]
    assert policy["allowed_modes"] == ["vulnerability_assessment"]
    assert "controlled_pentest" not in policy["allowed_modes"]
    assert policy["credentialed_scans_allowed"] is False
    assert policy["active_web_scans_allowed"] is False


async def test_agent_policy_keeps_schema_version_one_and_verifies(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, _ = await _site_with_default_network(db_session, organization)
    agent = _probe(site, organization, ProbeKind.AGENT, "laptop-4471")
    db_session.add(agent)
    await db_session.flush()

    policy = await build_policy_document(db_session, agent, get_settings())

    # Endpoints hard-reject any schema_version but 1; a bump would fail the whole
    # fleet closed, so target_mode is additive at version 1.
    assert policy["schema_version"] == 1
    signer = get_signer()
    signed = signer.sign_document(policy)
    assert signer.verify_document(signed) is True


async def test_scout_policy_still_declares_cidr_target_mode(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, network = await _site_with_default_network(db_session, organization)
    scout = _probe(site, organization, ProbeKind.SCOUT, "branch-scout")
    db_session.add(scout)
    await db_session.flush()
    db_session.add(NetworkScout(network_id=network.id, probe_id=scout.id, is_primary=True))
    await db_session.flush()

    policy = await build_policy_document(db_session, scout, get_settings())

    assert policy["target_mode"] == TARGET_MODE_CIDR
    assert policy["approved_cidrs"] == ["10.7.0.0/24"]
    assert "nmap" in policy["allowed_plugins"]


# ---------------------------------------------------------------------------
# Job dispatch
# ---------------------------------------------------------------------------


async def test_network_scan_job_is_refused_for_an_agent(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, network = await _site_with_default_network(db_session, organization)
    agent = _probe(site, organization, ProbeKind.AGENT, "laptop-4471")
    db_session.add(agent)
    await db_session.flush()
    db_session.add(NetworkScout(network_id=network.id, probe_id=agent.id, is_primary=False))
    await db_session.flush()

    with pytest.raises(JobValidationError, match="cannot run network assessments"):
        await create_scan_job(
            db_session,
            agent,
            get_settings(),
            targets=["10.7.0.0/24"],
            mode=JobMode.VULNERABILITY_ASSESSMENT,
            created_by=None,
        )


async def test_inventory_job_is_refused_for_a_scout(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, _ = await _site_with_default_network(db_session, organization)
    scout = _probe(site, organization, ProbeKind.SCOUT, "branch-scout")
    db_session.add(scout)
    await db_session.flush()
    asset = await _asset(db_session, site, organization)

    with pytest.raises(JobValidationError, match="only be dispatched to a VulnaAgent"):
        await create_agent_inventory_job(
            db_session, scout, get_settings(), asset_id=asset.id, created_by=None
        )


async def test_agent_inventory_job_targets_only_itself_and_carries_no_credentials(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, _ = await _site_with_default_network(db_session, organization)
    agent = _probe(site, organization, ProbeKind.AGENT, "laptop-4471")
    db_session.add(agent)
    await db_session.flush()
    asset = await _asset(db_session, site, organization)

    job = await create_agent_inventory_job(
        db_session, agent, get_settings(), asset_id=asset.id, created_by=None
    )

    assert job.requested_targets_json == [AGENT_SELF_TARGET]
    assert job.workflow_json == [
        {"stage": AGENT_INVENTORY_STAGE, "plugin": AGENT_INVENTORY_PLUGIN, "config": {}}
    ]
    assert job.credential_protocols_json == []
    assert "credential_envelope" not in job.envelope_json
    assert job.asset_id == asset.id
    # Not a test "of a network": it must not join the per-network exclusion.
    assert job.network_id is None
    # The stored envelope is the exact signed bytes the endpoint will verify.
    assert get_signer().verify_document(job.envelope_json) is True
    assert job.limits_json["max_hosts"] == 1


async def test_agent_inventory_job_rejects_an_asset_from_another_site(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, _ = await _site_with_default_network(db_session, organization)
    other_site, _ = await _site_with_default_network(db_session, organization)
    agent = _probe(site, organization, ProbeKind.AGENT, "laptop-4471")
    db_session.add(agent)
    await db_session.flush()
    foreign_asset = await _asset(db_session, other_site, organization)

    with pytest.raises(JobValidationError, match="does not exist at this endpoint's site"):
        await create_agent_inventory_job(
            db_session, agent, get_settings(), asset_id=foreign_asset.id, created_by=None
        )


# ---------------------------------------------------------------------------
# Scope isolation
# ---------------------------------------------------------------------------


async def test_agent_is_never_bound_to_the_sites_default_network(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, network = await _site_with_default_network(db_session, organization)
    agent = _probe(site, organization, ProbeKind.AGENT, "laptop-4471")
    db_session.add(agent)
    await db_session.flush()

    await networks_service.bind_probe_to_default_network(db_session, agent)
    await db_session.flush()

    bound = (
        await db_session.execute(
            select(NetworkScout.id).where(NetworkScout.probe_id == agent.id)
        )
    ).scalars().all()
    assert list(bound) == []


async def test_scout_is_still_bound_to_the_sites_default_network(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, network = await _site_with_default_network(db_session, organization)
    scout = _probe(site, organization, ProbeKind.SCOUT, "branch-scout")
    db_session.add(scout)
    await db_session.flush()

    await networks_service.bind_probe_to_default_network(db_session, scout)
    await db_session.flush()

    bound = (
        await db_session.execute(
            select(NetworkScout.network_id).where(NetworkScout.probe_id == scout.id)
        )
    ).scalars().all()
    assert list(bound) == [network.id]


async def test_agent_is_excluded_from_network_scout_selection_even_if_bound(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, network = await _site_with_default_network(db_session, organization)
    agent = _probe(site, organization, ProbeKind.AGENT, "laptop-4471")
    db_session.add(agent)
    await db_session.flush()
    # A binding created by hand must still not make the agent selectable.
    db_session.add(NetworkScout(network_id=network.id, probe_id=agent.id, is_primary=True))
    await db_session.flush()

    selected = await networks_service.select_network_scout(db_session, network.id)

    assert selected is None


async def test_enrolling_an_agent_kind_token_yields_an_unbound_agent(
    client: AsyncClient,
    admin_headers: dict[str, str],
    db_session: AsyncSession,
    organization: Organization,
) -> None:
    """The token fixes the kind, and an agent enrolls with no network binding.

    Minting an agent token has no API surface yet, so the token is created
    directly. This still covers the wiring that matters: that enrollment honors
    ``probe_kind`` and that the agent does not inherit the site's default network.
    """
    site_response = await client.post(
        "/api/v1/sites",
        json={"name": "Agent Site", "code": f"AG-{uuid.uuid4().hex[:5]}"},
        headers=admin_headers,
    )
    assert site_response.status_code == 201, site_response.text
    site_id = uuid.UUID(site_response.json()["id"])

    network = Network(
        organization_id=organization.id,
        site_id=site_id,
        name="Agent site LAN",
        enabled=True,
        is_default=True,
    )
    db_session.add(network)
    await db_session.flush()
    db_session.add(
        NetworkScope(
            organization_id=organization.id,
            site_id=site_id,
            network_id=network.id,
            name="Agent site range",
            cidr="10.9.0.0/24",
            enabled=True,
        )
    )
    generated = generate_token()
    db_session.add(
        EnrollmentToken(
            organization_id=organization.id,
            site_id=site_id,
            token_hash=generated.token_hash,
            short_code=generated.short_code,
            probe_name="laptop-4471",
            probe_kind=ProbeKind.AGENT,
            expires_at=datetime.now(UTC) + timedelta(minutes=15),
        )
    )
    await db_session.commit()

    enrolled = await client.post(
        "/api/v1/probes/enroll",
        json={"token": generated.secret, "csr_pem": generate_csr_pem()},
    )
    assert enrolled.status_code == 201, enrolled.text
    probe_id = uuid.UUID(enrolled.json()["probe_id"])

    probe = await db_session.get(Probe, probe_id)
    assert probe is not None
    assert probe.kind is ProbeKind.AGENT
    bound = (
        await db_session.execute(
            select(NetworkScout.id).where(NetworkScout.probe_id == probe_id)
        )
    ).scalars().all()
    assert list(bound) == []


async def test_default_probe_kind_is_scout(
    db_session: AsyncSession, organization: Organization
) -> None:
    site, _ = await _site_with_default_network(db_session, organization)
    now = datetime.now(UTC)
    # Constructed without an explicit kind, as every pre-existing row was.
    probe = Probe(
        organization_id=organization.id,
        site_id=site.id,
        name="legacy-scout",
        status=ProbeStatus.ENROLLED,
        certificate_fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
        enrolled_at=now,
        approved_at=now,
    )
    db_session.add(probe)
    await db_session.flush()

    assert probe.kind is ProbeKind.SCOUT
