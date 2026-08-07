"""Build the signed local policy delivered to a probe.

The local policy is the probe's independent source of truth for what it may
assess: approved CIDRs, allowed modes/plugins, and resource limits. The probe
verifies the Ed25519 signature and enforces the policy itself, so a compromised
orchestrator cannot direct a probe outside its approved scope.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.enums import ProbeKind
from app.models.network import Network, NetworkScout
from app.models.network_scope import NetworkScope
from app.models.probe import Probe
from app.models.relay import Relay

# Modes and plugins permitted for non-intrusive assessment: Nmap discovery,
# Nuclei vulnerability checks, testssl.sh TLS analysis, and passive ZAP.
_DEFAULT_ALLOWED_MODES = ["vulnerability_assessment"]
_DEFAULT_ALLOWED_PLUGINS = ["nmap", "nuclei", "testssl", "zap"]

# How a probe is permitted to choose targets at all. ``cidr`` is the historical
# behavior: targets must fall inside an approved range. ``self`` authorizes one
# thing only — the host the endpoint runs on — and carries no ranges whatsoever.
TARGET_MODE_CIDR = "cidr"
TARGET_MODE_SELF = "self"

# The only target a self-scoped endpoint may be given. Expressed as a real
# loopback prefix rather than a sentinel word so it parses under the same target
# grammar every endpoint already implements: an agent enforces "this target is
# loopback" as a positive check, and an endpoint holding a network policy rejects
# it for being outside its approved ranges. Both directions fail closed.
AGENT_SELF_TARGET = "127.0.0.1/32"

# A VulnaAgent runs local read-only collectors on one machine. It gets no network
# scanner, so a compromised orchestrator cannot turn a fleet of agents into a
# distributed scanner even if it could forge scope.
_AGENT_ALLOWED_MODES = ["vulnerability_assessment"]
_AGENT_ALLOWED_PLUGINS = ["windows_inventory"]

_DEFAULT_LIMITS = {
    "max_hosts": 256,
    "max_parallel_hosts": 8,
    "max_packets_per_second": 1000,
    "max_duration_seconds": 10800,
}

_AGENT_LIMITS = {
    "max_hosts": 1,
    "max_parallel_hosts": 1,
    # A local collector sends no network packets. The value is positive rather
    # than zero because the endpoint treats zero as "no limit".
    "max_packets_per_second": 1,
    "max_duration_seconds": 900,
}

_DURATION_HOST_STEP = 256
_MAX_DURATION_PER_HOST_STEP_SECONDS = 8 * 60 * 60
_MAX_DURATION_SECONDS = 48 * 60 * 60


def duration_limit_for_hosts(hosts: int) -> int:
    """Return the largest safe workflow budget the local policy may authorize.

    The policy must permit the heaviest built-in safe preset, while each job signs
    the smaller budget justified by its actual scanners. Eight hours per /24
    covers discovery plus Nuclei's template workload without making authorization
    open-ended; the independent 48-hour ceiling remains the absolute boundary.
    """
    steps = max(1, (max(1, hosts) + _DURATION_HOST_STEP - 1) // _DURATION_HOST_STEP)
    return min(_MAX_DURATION_SECONDS, _MAX_DURATION_PER_HOST_STEP_SECONDS * steps)


async def _probe_scopes(session: AsyncSession, probe: Probe) -> list[NetworkScope]:
    """Return the enabled ranges this probe may assess.

    Scope is sourced solely from networks the scout is bound to via
    :class:`NetworkScout` — the standalone/per-probe-pinned scope model is retired.
    A site's ranges reach its probes through the site's default network; a scout
    can also be bound to another site's network to scan it across an SD-WAN/VPN.
    """
    bound_networks = (
        select(NetworkScout.network_id)
        .join(Network, Network.id == NetworkScout.network_id)
        .where(NetworkScout.probe_id == probe.id, Network.enabled.is_(True))
    )
    result = await session.execute(
        select(NetworkScope)
        .where(
            NetworkScope.enabled.is_(True),
            NetworkScope.network_id.in_(bound_networks),
        )
        .order_by(NetworkScope.cidr.asc())
    )
    return list(result.scalars().all())


def _int_or_default(values: list[int | None], default: int) -> int:
    """Return the smallest positive limit among values, or the default."""
    present = [v for v in values if isinstance(v, int) and v > 0]
    return min(present) if present else default


def _agent_policy_document(probe: Probe) -> dict[str, Any]:
    """Build the self-scoped local policy for a VulnaAgent.

    An agent is authorized on exactly one thing: the host it is installed on.
    That is expressed by ``target_mode: "self"`` together with an empty range
    list, which is belt-and-braces on purpose. A current agent enforces
    loopback-only from ``target_mode``; anything that ignored the field would
    still find no approved range and reject every target, so the unknown-field
    case fails closed rather than open.

    Deliberately withheld: every network scanner, controlled-pentest mode, active
    web scanning, and credential delivery. An agent needs none of them — it reads
    local state as a local process — and withholding them here means a
    compromised orchestrator cannot repurpose a fleet of agents as a distributed
    scanner, because the signed policy each one independently enforces never
    permitted a scanner in the first place.
    """
    return {
        # Unchanged: the endpoint hard-rejects any schema_version but 1, so a bump
        # would fail every deployed endpoint closed. New fields are additive and
        # signature-safe because verification recanonicalizes the received keys.
        "schema_version": 1,
        # An agent's authority does not come from network scope, so there is no
        # scope version to track.
        "policy_version": 0,
        "probe_id": str(probe.id),
        "site_id": str(probe.site_id),
        "target_mode": TARGET_MODE_SELF,
        "approved_cidrs": [],
        "denied_cidrs": [],
        "allow_public_addresses": False,
        "allowed_modes": list(_AGENT_ALLOWED_MODES),
        "allowed_plugins": list(_AGENT_ALLOWED_PLUGINS),
        "active_web_scans_allowed": False,
        "credentialed_scans_allowed": False,
        "limits": dict(_AGENT_LIMITS),
    }


async def build_policy_document(
    session: AsyncSession, probe: Probe, settings: Settings
) -> dict[str, Any]:
    """Build the unsigned local-policy payload for a probe."""
    if probe.kind is ProbeKind.AGENT:
        return _agent_policy_document(probe)
    scopes = await _probe_scopes(session, probe)
    managed_relay_ids: set[str] = set()
    ordinary_scopes: list[NetworkScope] = []
    for scope in scopes:
        prefix = "Managed by relay "
        if scope.notes and scope.notes.startswith(prefix):
            managed_relay_ids.add(scope.notes.removeprefix(prefix).strip())
            if probe.name != settings.relay_scanner_probe_name:
                continue
        ordinary_scopes.append(scope)
    scopes = ordinary_scopes
    approved = [s.cidr for s in scopes]
    denied: list[str] = []
    if managed_relay_ids and probe.name == settings.relay_scanner_probe_name:
        relay_ids = []
        for value in managed_relay_ids:
            try:
                relay_ids.append(uuid.UUID(value))
            except ValueError:
                continue
        if relay_ids:
            relays = (await session.execute(select(Relay).where(Relay.id.in_(relay_ids)))).scalars()
            denied = sorted({cidr for relay in relays for cidr in relay.denied_cidrs_json})
    allow_public = any(s.allow_public_addresses for s in scopes)
    # The policy version tracks the latest scope change for the probe's site.
    policy_version = max((s.policy_version for s in scopes), default=0)

    max_hosts = _int_or_default([s.maximum_hosts for s in scopes], _DEFAULT_LIMITS["max_hosts"])
    limits = {
        "max_hosts": max_hosts,
        "max_parallel_hosts": _int_or_default(
            [s.maximum_concurrency for s in scopes], _DEFAULT_LIMITS["max_parallel_hosts"]
        ),
        "max_packets_per_second": _int_or_default(
            [s.maximum_packets_per_second for s in scopes],
            _DEFAULT_LIMITS["max_packets_per_second"],
        ),
        "max_duration_seconds": duration_limit_for_hosts(max_hosts),
    }

    # Controlled-pentest mode, Metasploit, and active ZAP are permitted only for a
    # scout an operator has explicitly enabled. Passive ZAP remains part of the
    # ordinary assessment policy; the Scout independently rejects a limited-active
    # ZAP profile unless this signed flag is true.
    allowed_modes = list(_DEFAULT_ALLOWED_MODES)
    allowed_plugins = list(_DEFAULT_ALLOWED_PLUGINS)
    if getattr(probe, "pentest_enabled", False):
        allowed_modes.append("controlled_pentest")
        allowed_plugins.append("metasploit")
    credentialed_scans_allowed = bool(
        getattr(probe, "credentialed_scans_enabled", False)
        and getattr(probe, "encryption_public_key_b64", None)
    )
    if credentialed_scans_allowed:
        allowed_plugins.extend(["ssh_inventory", "winrm_inventory"])

    # The document is deterministic given the probe's scopes/limits so its hash
    # is stable across fetches; the probe uses that hash for change detection.
    return {
        "schema_version": 1,
        "policy_version": policy_version,
        "probe_id": str(probe.id),
        "site_id": str(probe.site_id),
        # Always present so an endpoint never has to infer its authority model
        # from the absence of a field.
        "target_mode": TARGET_MODE_CIDR,
        "approved_cidrs": approved,
        "denied_cidrs": denied,
        "allow_public_addresses": allow_public,
        "allowed_modes": allowed_modes,
        "allowed_plugins": allowed_plugins,
        "active_web_scans_allowed": bool(getattr(probe, "pentest_enabled", False)),
        "credentialed_scans_allowed": credentialed_scans_allowed,
        "limits": limits,
    }
