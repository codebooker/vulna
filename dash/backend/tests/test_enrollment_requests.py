"""Interactive enrolment: a machine asks, an administrator approves.

The property these tests exist to protect is that approval is a decision about a
*key*, not about a name. Everything an unauthenticated requester says about itself
is decoration; the verification code an administrator matches is derived from the
public key that the issued certificate will bind to.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from app.models.enrollment_request import EnrollmentRequest
from app.models.enums import EnrollmentRequestStatus, ProbeKind, ProbeStatus
from app.models.probe import Probe
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tests.conftest import generate_csr_pem

REQUESTS_URL = "/api/v1/probes/enrollment-requests"


def csr_for(key: ec.EllipticCurvePrivateKey, common_name: str) -> str:
    """A CSR for a caller-supplied key, so a test can vary key and name apart."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


async def open_site(client: AsyncClient, admin_headers: dict[str, str]) -> tuple[str, str]:
    """Create a site and turn on open enrolment. Returns (site_id, code)."""
    code = f"OE-{uuid.uuid4().hex[:5]}"
    created = await client.post(
        "/api/v1/sites", json={"name": "Open site", "code": code}, headers=admin_headers
    )
    assert created.status_code == 201, created.text
    site_id = str(created.json()["id"])
    assert created.json()["allow_open_enrollment"] is False

    updated = await client.patch(
        f"/api/v1/sites/{site_id}",
        json={"allow_open_enrollment": True},
        headers=admin_headers,
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["allow_open_enrollment"] is True
    return site_id, code


async def submit(
    client: AsyncClient, code: str, *, csr_pem: str | None = None, hostname: str | None = None
) -> tuple[int, dict[str, object]]:
    body: dict[str, object] = {"site_code": code, "csr_pem": csr_pem or generate_csr_pem()}
    if hostname is not None:
        body["hostname"] = hostname
    response = await client.post(REQUESTS_URL, json=body)
    return response.status_code, dict(response.json())


# ---------------------------------------------------------------------------
# The happy path, end to end
# ---------------------------------------------------------------------------


async def test_request_is_approved_and_the_machine_collects_its_certificate(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    _, code = await open_site(client, admin_headers)

    key = ec.generate_private_key(ec.SECP256R1())
    status_code, created = await submit(
        client, code, csr_pem=csr_for(key, "vulnaagent"), hostname="FINANCE-PC-04"
    )
    assert status_code == 201, created
    request_id = created["request_id"]
    assert created["status"] == "pending"

    # Before approval the machine gets a status and nothing else. This is the
    # whole safety argument for leaving the endpoint unauthenticated.
    waiting = await client.get(f"{REQUESTS_URL}/{request_id}/status")
    assert waiting.status_code == 200
    assert waiting.json() == {"status": "pending", "enrollment": None}

    listed = await client.get(REQUESTS_URL, headers=admin_headers)
    assert listed.status_code == 200, listed.text
    entry = next(item for item in listed.json()["items"] if item["id"] == request_id)
    # What the administrator matches against the machine's screen.
    assert entry["verification_code"] == created["verification_code"]
    assert entry["hostname"] == "FINANCE-PC-04"
    assert entry["probe_kind"] == ProbeKind.AGENT.value

    approved = await client.post(f"{REQUESTS_URL}/{request_id}/approve", headers=admin_headers)
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    probe_id = approved.json()["probe_id"]
    assert probe_id is not None

    collected = await client.get(f"{REQUESTS_URL}/{request_id}/status")
    assert collected.status_code == 200
    body = collected.json()
    assert body["status"] == "approved"
    enrollment = body["enrollment"]
    assert enrollment["probe_id"] == probe_id

    # The certificate must bind the key the machine actually holds, or the
    # verification code an administrator matched meant nothing.
    cert = x509.load_pem_x509_certificate(enrollment["certificate_pem"].encode())
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == probe_id

    probe = await db_session.get(Probe, uuid.UUID(probe_id))
    assert probe is not None
    assert probe.kind is ProbeKind.AGENT
    # Approving the request is the approval; the endpoint is not left pending a
    # second, identical decision.
    assert probe.status is ProbeStatus.ENROLLED
    assert probe.name == "FINANCE-PC-04"


# ---------------------------------------------------------------------------
# The verification code identifies a key, not a claim
# ---------------------------------------------------------------------------


async def test_verification_code_follows_the_key_not_the_hostname(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    _, code = await open_site(client, admin_headers)
    key = ec.generate_private_key(ec.SECP256R1())

    _, honest = await submit(client, code, csr_pem=csr_for(key, "one"), hostname="FINANCE-PC-04")
    # An attacker naming their machine identically gets a different code, because
    # they cannot present someone else's key.
    _, impostor = await submit(client, code, hostname="FINANCE-PC-04")
    assert honest["verification_code"] != impostor["verification_code"]

    # And the same key under a different claimed name keeps its code, so an
    # administrator reading it off a screen is not misled by a rename.
    same_key_different_name = csr_for(key, "two")
    assert same_key_different_name != csr_for(key, "one")
    _, again = await submit(client, code, csr_pem=same_key_different_name, hostname="OTHER")
    assert again["verification_code"] == honest["verification_code"]


async def test_a_malformed_or_unsigned_request_is_refused(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    _, code = await open_site(client, admin_headers)
    status_code, body = await submit(client, code, csr_pem="-----BEGIN CERTIFICATE REQUEST-----\n")
    assert status_code == 422, body


# ---------------------------------------------------------------------------
# Closed by default
# ---------------------------------------------------------------------------


async def test_a_site_refuses_requests_until_open_enrolment_is_turned_on(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    code = f"CL-{uuid.uuid4().hex[:5]}"
    created = await client.post(
        "/api/v1/sites", json={"name": "Closed site", "code": code}, headers=admin_headers
    )
    assert created.status_code == 201, created.text

    status_code, _ = await submit(client, code)
    assert status_code == 403


async def test_an_unknown_site_is_indistinguishable_from_a_closed_one(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    code = f"CL-{uuid.uuid4().hex[:5]}"
    created = await client.post(
        "/api/v1/sites", json={"name": "Closed site", "code": code}, headers=admin_headers
    )
    assert created.status_code == 201, created.text

    closed_status, closed_body = await submit(client, code)
    unknown_status, unknown_body = await submit(client, f"NOPE-{uuid.uuid4().hex[:5]}")
    # Identical answers, so an unauthenticated caller cannot map which sites exist
    # or which are currently accepting.
    assert (closed_status, closed_body) == (unknown_status, unknown_body)


# ---------------------------------------------------------------------------
# Denial, expiry, and repeat submission
# ---------------------------------------------------------------------------


async def test_denying_discards_the_key_material_and_issues_nothing(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    _, code = await open_site(client, admin_headers)
    _, created = await submit(client, code)
    request_id = str(created["request_id"])

    denied = await client.post(f"{REQUESTS_URL}/{request_id}/deny", headers=admin_headers)
    assert denied.status_code == 200, denied.text
    assert denied.json()["status"] == "denied"
    assert denied.json()["probe_id"] is None

    polled = await client.get(f"{REQUESTS_URL}/{request_id}/status")
    assert polled.json() == {"status": "denied", "enrollment": None}

    stored = await db_session.get(EnrollmentRequest, uuid.UUID(request_id))
    assert stored is not None
    await db_session.refresh(stored)
    assert stored.csr_pem == ""
    assert stored.certificate_pem is None
    assert (await db_session.scalar(select(Probe).where(Probe.id == uuid.uuid4()))) is None


async def test_a_decided_request_cannot_be_decided_again(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    _, code = await open_site(client, admin_headers)
    _, created = await submit(client, code)
    request_id = str(created["request_id"])

    assert (
        await client.post(f"{REQUESTS_URL}/{request_id}/approve", headers=admin_headers)
    ).status_code == 200
    # A second approval would mint a second endpoint for one decision.
    repeat = await client.post(f"{REQUESTS_URL}/{request_id}/approve", headers=admin_headers)
    assert repeat.status_code == 409
    denial = await client.post(f"{REQUESTS_URL}/{request_id}/deny", headers=admin_headers)
    assert denial.status_code == 409


async def test_a_lapsed_request_expires_without_a_sweep_having_run(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    _, code = await open_site(client, admin_headers)
    _, created = await submit(client, code)
    request_id = uuid.UUID(str(created["request_id"]))

    stored = await db_session.get(EnrollmentRequest, request_id)
    assert stored is not None
    stored.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()

    polled = await client.get(f"{REQUESTS_URL}/{request_id}/status")
    assert polled.json()["status"] == "expired"
    # Still stored as pending, so this is derived rather than swept.
    refreshed = await db_session.get(EnrollmentRequest, request_id)
    assert refreshed is not None
    await db_session.refresh(refreshed)
    assert refreshed.status is EnrollmentRequestStatus.PENDING

    late = await client.post(f"{REQUESTS_URL}/{request_id}/approve", headers=admin_headers)
    assert late.status_code == 409


async def test_resubmitting_the_same_key_reuses_the_pending_request(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    _, code = await open_site(client, admin_headers)
    key = ec.generate_private_key(ec.SECP256R1())

    _, first = await submit(client, code, csr_pem=csr_for(key, "vulnaagent"))
    # A retried installer or a restarted service must not queue a second entry an
    # administrator has to disambiguate.
    _, second = await submit(client, code, csr_pem=csr_for(key, "vulnaagent"))
    assert first["request_id"] == second["request_id"]

    listed = await client.get(REQUESTS_URL, headers=admin_headers)
    matching = [
        item for item in listed.json()["items"] if item["id"] == str(first["request_id"])
    ]
    assert len(matching) == 1


# ---------------------------------------------------------------------------
# Authorization on the administrative half
# ---------------------------------------------------------------------------


async def test_deciding_requires_an_authenticated_administrator(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    _, code = await open_site(client, admin_headers)
    _, created = await submit(client, code)
    request_id = str(created["request_id"])

    assert (await client.get(REQUESTS_URL)).status_code == 401
    assert (await client.post(f"{REQUESTS_URL}/{request_id}/approve")).status_code == 401
    assert (await client.post(f"{REQUESTS_URL}/{request_id}/deny")).status_code == 401

    # Unapproved throughout.
    assert (await client.get(f"{REQUESTS_URL}/{request_id}/status")).json()["status"] == "pending"


async def test_listing_never_exposes_key_material(
    client: AsyncClient, admin_headers: dict[str, str]
) -> None:
    _, code = await open_site(client, admin_headers)
    await submit(client, code)

    listed = await client.get(REQUESTS_URL, headers=admin_headers)
    for item in listed.json()["items"]:
        assert "csr_pem" not in item
        assert "certificate_pem" not in item


async def test_pending_only_paginates_over_pending_requests_not_over_the_page(
    client: AsyncClient, admin_headers: dict[str, str], db_session: AsyncSession
) -> None:
    _, code = await open_site(client, admin_headers)
    ids = []
    for _ in range(4):
        _, created = await submit(client, code)
        ids.append(uuid.UUID(str(created["request_id"])))

    # Lapse the two most recent, which is what a naive filter-after-paging would
    # drop from the first page while still reporting four.
    for request_id in ids[2:]:
        stored = await db_session.get(EnrollmentRequest, request_id)
        assert stored is not None
        stored.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()

    listed = await client.get(f"{REQUESTS_URL}?limit=2", headers=admin_headers)
    body = listed.json()
    assert body["total"] == 2
    assert {item["id"] for item in body["items"]} == {str(i) for i in ids[:2]}
    assert all(item["status"] == "pending" for item in body["items"])
