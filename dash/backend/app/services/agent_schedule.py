"""Keep every enrolled VulnaAgent reporting on its own, without an operator.

An agent is meant to be installed once and then simply keep reporting. That needs
something to ask it for inventory on a cadence, and the existing scan scheduler
cannot: :class:`ScanSchedule` is built around a network and its bound scout, and an
agent has neither.

This is deliberately not a per-agent schedule row. A fleet is hundreds of
identical endpoints, and a row per machine would mean an operator maintaining
hundreds of near-identical schedules and pruning them as machines are retired.
Instead the cadence is a single interval and the sweep derives what is due from
each agent's own last run, so an agent enrolled a minute ago is picked up with no
further configuration and a retired one simply stops being considered.

The sweep never bypasses the ordinary path: it creates the same signed, scoped job
an operator would, so an agent still verifies a signature and still refuses
anything but its own host.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.enums import ProbeKind, ProbeStatus
from app.models.probe import Probe
from app.models.scan_job import ScanJob
from app.services.jobs import (
    JobValidationError,
    create_agent_inventory_job,
    resolve_agent_asset,
)


async def due_agents(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID | None,
    now: datetime,
    interval: timedelta,
    limit: int,
) -> list[Probe]:
    """Enrolled agents whose most recent inventory job is older than ``interval``.

    An agent that has never run is due immediately, which is what makes a freshly
    installed endpoint report without anyone touching the orchestrator.

    The result is ordered oldest-first and capped, so a fleet that all falls due
    together is worked through over several sweeps rather than dispatched at once.
    """
    last_job = (
        select(ScanJob.probe_id, func.max(ScanJob.created_at).label("last_created"))
        .group_by(ScanJob.probe_id)
        .subquery()
    )
    stmt = (
        select(Probe)
        .outerjoin(last_job, last_job.c.probe_id == Probe.id)
        .where(
            Probe.kind == ProbeKind.AGENT,
            Probe.status == ProbeStatus.ENROLLED,
            or_(
                last_job.c.last_created.is_(None),
                last_job.c.last_created <= now - interval,
            ),
        )
        .order_by(last_job.c.last_created.asc().nullsfirst())
        .limit(limit)
    )
    if organization_id is not None:
        stmt = stmt.where(Probe.organization_id == organization_id)
    return list((await session.execute(stmt)).scalars())


async def dispatch_due_agent_inventories(
    session: AsyncSession,
    settings: Settings,
    *,
    organization_id: uuid.UUID | None = None,
    now: datetime | None = None,
) -> int:
    """Queue an inventory job for every agent that is due. Returns the count."""
    now = now or datetime.now(UTC)
    interval = timedelta(minutes=settings.agent_inventory_interval_minutes)
    agents = await due_agents(
        session,
        organization_id=organization_id,
        now=now,
        interval=interval,
        limit=settings.agent_inventory_max_dispatch_per_sweep,
    )

    dispatched = 0
    for agent in agents:
        try:
            asset = await resolve_agent_asset(session, agent, now=now)
            await create_agent_inventory_job(
                session,
                agent,
                settings,
                asset_id=asset.id,
                # No operator initiated this; the audit trail records the system.
                created_by=None,
            )
        except JobValidationError:
            # One endpoint in a bad state must not stop the rest of the fleet
            # reporting. The condition is visible on the endpoint itself.
            continue
        dispatched += 1
    return dispatched
