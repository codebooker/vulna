"""Fleet-wide agent inventory cadence: what is due, and what must be left alone."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from app.core.config import get_settings
from app.models.enums import JobMode, JobStatus, ProbeKind, ProbeStatus
from app.models.organization import Organization
from app.models.probe import Probe
from app.models.scan_job import ScanJob
from app.models.site import Site
from app.services.agent_schedule import dispatch_due_agent_inventories, due_agents
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

NOW = datetime(2026, 8, 6, 12, 0, tzinfo=UTC)


async def _site(session: AsyncSession, organization: Organization) -> Site:
    site = Site(
        organization_id=organization.id,
        name="Fleet",
        code=f"FL-{uuid.uuid4().hex[:6]}",
        timezone="UTC",
    )
    session.add(site)
    await session.flush()
    return site


async def _probe(
    session: AsyncSession,
    organization: Organization,
    site: Site,
    *,
    kind: ProbeKind = ProbeKind.AGENT,
    status: ProbeStatus = ProbeStatus.ENROLLED,
    name: str = "laptop",
) -> Probe:
    probe = Probe(
        organization_id=organization.id,
        site_id=site.id,
        kind=kind,
        name=name,
        status=status,
        certificate_fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
        enrolled_at=NOW,
        approved_at=NOW,
    )
    session.add(probe)
    await session.flush()
    return probe


async def _past_job(session: AsyncSession, probe: Probe, *, created_at: datetime) -> None:
    job = ScanJob(
        organization_id=probe.organization_id,
        site_id=probe.site_id,
        probe_id=probe.id,
        mode=JobMode.VULNERABILITY_ASSESSMENT,
        status=JobStatus.COMPLETED,
        job_signature="sig",
        not_before=created_at,
        expires_at=created_at + timedelta(minutes=15),
    )
    session.add(job)
    await session.flush()
    # created_at is server-defaulted, so it is set after the insert.
    job.created_at = created_at
    await session.flush()


async def test_a_newly_enrolled_agent_is_due_immediately(
    db_session: AsyncSession, organization: Organization
) -> None:
    """The point of the whole feature: install it and it starts reporting."""
    site = await _site(db_session, organization)
    agent = await _probe(db_session, organization, site)

    due = await due_agents(
        db_session,
        organization_id=organization.id,
        now=NOW,
        interval=timedelta(hours=12),
        limit=50,
    )

    assert [p.id for p in due] == [agent.id]


async def test_an_agent_that_ran_recently_is_not_due(
    db_session: AsyncSession, organization: Organization
) -> None:
    site = await _site(db_session, organization)
    agent = await _probe(db_session, organization, site)
    await _past_job(db_session, agent, created_at=NOW - timedelta(hours=1))

    due = await due_agents(
        db_session,
        organization_id=organization.id,
        now=NOW,
        interval=timedelta(hours=12),
        limit=50,
    )

    assert due == []


async def test_an_agent_past_the_interval_is_due_again(
    db_session: AsyncSession, organization: Organization
) -> None:
    site = await _site(db_session, organization)
    agent = await _probe(db_session, organization, site)
    await _past_job(db_session, agent, created_at=NOW - timedelta(hours=13))

    due = await due_agents(
        db_session,
        organization_id=organization.id,
        now=NOW,
        interval=timedelta(hours=12),
        limit=50,
    )

    assert [p.id for p in due] == [agent.id]


async def test_scouts_and_unapproved_agents_are_never_swept(
    db_session: AsyncSession, organization: Organization
) -> None:
    """A Scout has its own schedule, and an unapproved endpoint has no authority."""
    site = await _site(db_session, organization)
    await _probe(db_session, organization, site, kind=ProbeKind.SCOUT, name="scout")
    await _probe(
        db_session, organization, site, status=ProbeStatus.PENDING_ENROLLMENT, name="pending"
    )
    await _probe(db_session, organization, site, status=ProbeStatus.REVOKED, name="revoked")
    await _probe(db_session, organization, site, status=ProbeStatus.DISABLED, name="disabled")

    due = await due_agents(
        db_session,
        organization_id=organization.id,
        now=NOW,
        interval=timedelta(hours=12),
        limit=50,
    )

    assert due == []


async def test_a_fleet_falling_due_together_is_paced(
    db_session: AsyncSession, organization: Organization
) -> None:
    """Hundreds of endpoints must not all be queued in one sweep."""
    site = await _site(db_session, organization)
    for i in range(10):
        await _probe(db_session, organization, site, name=f"laptop-{i}")

    due = await due_agents(
        db_session,
        organization_id=organization.id,
        now=NOW,
        interval=timedelta(hours=12),
        limit=4,
    )

    assert len(due) == 4


async def test_the_longest_waiting_agent_is_served_first(
    db_session: AsyncSession, organization: Organization
) -> None:
    site = await _site(db_session, organization)
    recent = await _probe(db_session, organization, site, name="recent")
    await _past_job(db_session, recent, created_at=NOW - timedelta(hours=13))
    stale = await _probe(db_session, organization, site, name="stale")
    await _past_job(db_session, stale, created_at=NOW - timedelta(days=5))

    due = await due_agents(
        db_session,
        organization_id=organization.id,
        now=NOW,
        interval=timedelta(hours=12),
        limit=1,
    )

    assert [p.id for p in due] == [stale.id], "the most overdue endpoint should not starve"


async def test_the_sweep_creates_a_real_signed_job_and_the_agents_asset(
    db_session: AsyncSession, organization: Organization
) -> None:
    """The sweep uses the ordinary path, so the endpoint still verifies a signature."""
    site = await _site(db_session, organization)
    agent = await _probe(db_session, organization, site, name="laptop-4471")

    dispatched = await dispatch_due_agent_inventories(
        db_session, get_settings(), organization_id=organization.id, now=NOW
    )

    assert dispatched == 1
    job = await db_session.scalar(select(ScanJob).where(ScanJob.probe_id == agent.id))
    assert job is not None
    assert job.requested_targets_json == ["127.0.0.1/32"]
    assert job.asset_id is not None
    assert job.job_signature
    # Nobody initiated it, so no user is recorded as the actor.
    assert job.created_by is None


async def test_a_second_sweep_does_not_queue_a_duplicate(
    db_session: AsyncSession, organization: Organization
) -> None:
    site = await _site(db_session, organization)
    await _probe(db_session, organization, site)

    first = await dispatch_due_agent_inventories(
        db_session, get_settings(), organization_id=organization.id, now=NOW
    )
    second = await dispatch_due_agent_inventories(
        db_session, get_settings(), organization_id=organization.id, now=NOW
    )

    assert (first, second) == (1, 0)
