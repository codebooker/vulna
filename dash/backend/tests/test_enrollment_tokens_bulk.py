"""Bulk enrollment tokens: TTL choices, reuse caps, and premature revocation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from app.models.enrollment_token import EnrollmentToken
from app.models.enums import ProbeKind
from app.models.probe import Probe
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tests.conftest import generate_csr_pem

TOKENS_URL = "/api/v1/probes/enrollment-tokens"


async def _site(client: AsyncClient, admin_headers: dict[str, str]) -> str:
    response = await client.post(
        "/api/v1/sites",
        json={"name": "Rollout", "code": f"RO-{uuid.uuid4().hex[:5]}"},
        headers=admin_headers,
    )
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


async def _mint(
    client: AsyncClient, admin_headers: dict[str, str], site_id: str, **overrides: object
) -> dict[str, object]:
    body: dict[str, object] = {"site_id": site_id, "probe_name": "endpoint"}
    body.update(overrides)
    response = await client.post(TOKENS_URL, json=body, headers=admin_headers)
    assert response.status_code == 201, response.text
    return dict(response.json())


async def _enroll(
    client: AsyncClient, secret: object, hostname: str | None = None
) -> AsyncClient.__class__:
    body: dict[str, object] = {"token": secret, "csr_pem": generate_csr_pem()}
    if hostname is not None:
        body["hostname"] = hostname
    return await client.post("/api/v1/probes/enroll", json=body)


# ---------------------------------------------------------------------------
# TTL choices
# ---------------------------------------------------------------------------


async def test_ttl_fifteen_minutes_and_eight_hours(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)
    before = datetime.now(UTC)

    short = await _mint(client, admin_headers, site_id, ttl="15m")
    long_lived = await _mint(client, admin_headers, site_id, ttl="8h")

    short_expiry = datetime.fromisoformat(str(short["expires_at"]))
    long_expiry = datetime.fromisoformat(str(long_lived["expires_at"]))
    assert timedelta(minutes=14) <= short_expiry - before <= timedelta(minutes=16)
    assert timedelta(hours=7, minutes=59) <= long_expiry - before <= timedelta(hours=8, minutes=1)


async def test_ttl_unlimited_mints_a_token_with_no_expiry(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)

    token = await _mint(client, admin_headers, site_id, ttl="unlimited")

    assert token["expires_at"] is None
    # And it is genuinely redeemable, not merely recorded as unexpiring.
    enrolled = await _enroll(client, token["token"])
    assert enrolled.status_code == 201, enrolled.text


async def test_omitting_ttl_keeps_the_configured_default(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)

    token = await _mint(client, admin_headers, site_id)

    assert token["expires_at"] is not None


async def test_unknown_ttl_is_rejected(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)

    response = await client.post(
        TOKENS_URL,
        json={"site_id": site_id, "probe_name": "endpoint", "ttl": "forever"},
        headers=admin_headers,
    )

    assert response.status_code == 422, response.text


# ---------------------------------------------------------------------------
# Reuse
# ---------------------------------------------------------------------------


async def test_default_token_remains_single_use(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id)
    assert token["max_enrollments"] == 1

    first = await _enroll(client, token["token"])
    second = await _enroll(client, token["token"])

    assert first.status_code == 201, first.text
    assert second.status_code == 400, second.text


async def test_capped_token_enrolls_up_to_the_cap_then_refuses(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id, max_enrollments=3)

    statuses = [
        (await _enroll(client, token["token"], hostname=f"host-{i}")).status_code
        for i in range(4)
    ]

    assert statuses == [201, 201, 201, 400]


async def test_uncapped_token_enrolls_repeatedly(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id, max_enrollments=None)
    assert token["max_enrollments"] is None

    for i in range(5):
        response = await _enroll(client, token["token"], hostname=f"laptop-{i}")
        assert response.status_code == 201, response.text

    stored = await db_session.get(EnrollmentToken, uuid.UUID(str(token["id"])))
    assert stored is not None
    assert stored.enrollment_count == 5


async def test_zero_max_enrollments_is_rejected(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)

    response = await client.post(
        TOKENS_URL,
        json={"site_id": site_id, "probe_name": "endpoint", "max_enrollments": 0},
        headers=admin_headers,
    )

    assert response.status_code == 422, response.text


# ---------------------------------------------------------------------------
# Naming
# ---------------------------------------------------------------------------


async def test_reusable_token_names_each_probe_by_its_hostname(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id, max_enrollments=None)

    for hostname in ("LAPTOP-4471", "laptop 88;rm -rf /"):
        response = await _enroll(client, token["token"], hostname=hostname)
        assert response.status_code == 201, response.text

    names = sorted(
        (
            await db_session.execute(
                select(Probe.name).where(Probe.site_id == uuid.UUID(site_id))
            )
        )
        .scalars()
        .all()
    )
    # Preserved verbatim where safe. Unsafe characters collapse to a hyphen, so
    # the shell metacharacters are neutralized rather than stored raw; the doubled
    # hyphen is the already-safe "-" in "-rf" following a collapsed space.
    assert names == ["LAPTOP-4471", "laptop-88-rm--rf"]


async def test_reusable_token_without_a_hostname_still_names_probes_distinctly(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id, probe_name="agent", max_enrollments=None)

    for _ in range(3):
        response = await _enroll(client, token["token"])
        assert response.status_code == 201, response.text

    names = (
        (
            await db_session.execute(
                select(Probe.name).where(Probe.site_id == uuid.UUID(site_id))
            )
        )
        .scalars()
        .all()
    )
    assert len(set(names)) == 3
    assert all(name.startswith("agent-") for name in names)


async def test_single_use_token_keeps_the_administrators_chosen_name(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id, probe_name="branch-scout")

    # A hostname is offered but must be ignored for a single-use token.
    response = await _enroll(client, token["token"], hostname="something-else")
    assert response.status_code == 201, response.text

    probe = await db_session.get(Probe, uuid.UUID(response.json()["probe_id"]))
    assert probe is not None
    assert probe.name == "branch-scout"


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------


async def test_revoking_a_token_makes_it_immediately_unusable(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id, ttl="unlimited", max_enrollments=None)
    first = await _enroll(client, token["token"], hostname="before")
    assert first.status_code == 201, first.text

    revoked = await client.post(
        f"{TOKENS_URL}/{token['id']}/revoke", headers=admin_headers
    )

    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["status"] == "revoked"
    assert revoked.json()["revoked_at"] is not None
    # Unexpired and uncapped, yet refused: revocation alone is disqualifying.
    after = await _enroll(client, token["token"], hostname="after")
    assert after.status_code == 400, after.text


async def test_revocation_is_idempotent(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id)

    first = await client.post(f"{TOKENS_URL}/{token['id']}/revoke", headers=admin_headers)
    second = await client.post(f"{TOKENS_URL}/{token['id']}/revoke", headers=admin_headers)

    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert first.json()["revoked_at"] == second.json()["revoked_at"]


async def test_revoking_a_token_does_not_affect_probes_it_already_enrolled(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id, max_enrollments=None)
    enrolled = await _enroll(client, token["token"], hostname="already-here")
    probe_id = uuid.UUID(enrolled.json()["probe_id"])

    await client.post(f"{TOKENS_URL}/{token['id']}/revoke", headers=admin_headers)

    probe = await db_session.get(Probe, probe_id)
    assert probe is not None
    assert probe.revoked_at is None


async def test_revoking_an_unknown_token_is_not_found(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    response = await client.post(
        f"{TOKENS_URL}/{uuid.uuid4()}/revoke", headers=admin_headers
    )

    assert response.status_code == 404, response.text


async def test_viewer_cannot_list_or_revoke_tokens(
    client: AsyncClient, admin_headers: dict[str, str], viewer_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id)

    listed = await client.get(TOKENS_URL, headers=viewer_headers)
    revoked = await client.post(f"{TOKENS_URL}/{token['id']}/revoke", headers=viewer_headers)

    assert listed.status_code == 403, listed.text
    assert revoked.status_code == 403, revoked.text


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------


async def test_listing_reports_status_and_never_the_secret(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    site_id = await _site(client, admin_headers)
    active = await _mint(client, admin_headers, site_id, ttl="unlimited", max_enrollments=None)
    spent = await _mint(client, admin_headers, site_id)
    await _enroll(client, spent["token"])
    revoked = await _mint(client, admin_headers, site_id)
    await client.post(f"{TOKENS_URL}/{revoked['id']}/revoke", headers=admin_headers)
    expired = await _mint(client, admin_headers, site_id, ttl="15m")
    stored = await db_session.get(EnrollmentToken, uuid.UUID(str(expired["id"])))
    assert stored is not None
    stored.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()

    listed = await client.get(TOKENS_URL, params={"site_id": site_id}, headers=admin_headers)

    assert listed.status_code == 200, listed.text
    by_id = {item["id"]: item for item in listed.json()["items"]}
    assert by_id[str(active["id"])]["status"] == "active"
    assert by_id[str(spent["id"])]["status"] == "exhausted"
    assert by_id[str(revoked["id"])]["status"] == "revoked"
    assert by_id[str(expired["id"])]["status"] == "expired"
    for item in by_id.values():
        assert "token" not in item
        assert "token_hash" not in item


async def test_listing_can_filter_to_redeemable_tokens_only(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    site_id = await _site(client, admin_headers)
    active = await _mint(client, admin_headers, site_id, ttl="unlimited", max_enrollments=None)
    dead = await _mint(client, admin_headers, site_id)
    await client.post(f"{TOKENS_URL}/{dead['id']}/revoke", headers=admin_headers)

    listed = await client.get(
        TOKENS_URL,
        params={"site_id": site_id, "active_only": True},
        headers=admin_headers,
    )

    ids = [item["id"] for item in listed.json()["items"]]
    assert ids == [str(active["id"])]


# ---------------------------------------------------------------------------
# Agent-kind tokens
# ---------------------------------------------------------------------------


async def test_agent_kind_token_enrolls_agents(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(
        client,
        admin_headers,
        site_id,
        probe_name="agent",
        probe_kind="agent",
        ttl="8h",
        max_enrollments=None,
    )
    assert token["probe_kind"] == "agent"

    response = await _enroll(client, token["token"], hostname="laptop-4471")
    assert response.status_code == 201, response.text

    probe = await db_session.get(Probe, uuid.UUID(response.json()["probe_id"]))
    assert probe is not None
    assert probe.kind is ProbeKind.AGENT
    assert probe.name == "laptop-4471"


async def test_token_kind_cannot_be_overridden_by_the_enrolling_endpoint(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    site_id = await _site(client, admin_headers)
    token = await _mint(client, admin_headers, site_id, probe_kind="agent")

    # The endpoint asks to be a Scout; the token decides, so it stays an agent.
    response = await client.post(
        "/api/v1/probes/enroll",
        json={
            "token": token["token"],
            "csr_pem": generate_csr_pem(),
            "probe_kind": "scout",
            "kind": "scout",
        },
    )
    assert response.status_code == 201, response.text

    probe = await db_session.get(Probe, uuid.UUID(response.json()["probe_id"]))
    assert probe is not None
    assert probe.kind is ProbeKind.AGENT
