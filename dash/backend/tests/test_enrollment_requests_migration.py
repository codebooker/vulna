"""The enrollment_requests table as Alembic actually builds it.

The rest of the enrolment tests run against tables created from the models, so
they cannot see a migration that disagrees with them. That gap is not theoretical:
this table shipped without the ``created_at`` default its mixin relies on, and
every test passed while the first insert on a migrated database failed.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

pytestmark = pytest.mark.release_gate
BACKEND = Path(__file__).resolve().parents[1]


def _alembic(database: Path, *args: str) -> None:
    result = subprocess.run(  # noqa: S603 - fixed interpreter/test arguments
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND,
        env={**os.environ, "VULNA_DATABASE_URL": f"sqlite+aiosqlite:///{database}"},
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_a_request_inserts_the_way_the_application_writes_it(tmp_path: Path) -> None:
    database = tmp_path / "enrolment.db"
    _alembic(database, "upgrade", "head")

    # Exactly the columns the service supplies. Anything else the table requires
    # has to come from a database-side default, which is the thing under test.
    with sqlite3.connect(database) as connection:
        connection.execute(
            """
            INSERT INTO enrollment_requests
                (id, organization_id, site_id, status, probe_kind, csr_pem,
                 public_key_fingerprint, verification_code, hostname, source_ip, expires_at)
            VALUES (?, ?, ?, 'pending', 'agent', 'csr', ?, '7425-139A', 'PC-01', '10.1.1.50', ?)
            """,
            (
                str(uuid.uuid4()),
                str(uuid.uuid4()),
                str(uuid.uuid4()),
                "7425139a" + "0" * 56,
                (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            ),
        )
        stored = connection.execute(
            "SELECT created_at, certificate_pem FROM enrollment_requests"
        ).fetchone()

    assert stored[0] is not None, "created_at must be filled by the database"
    # Nothing is granted at insert time; the certificate column stays empty until
    # an administrator approves.
    assert stored[1] is None


def _insert_minimal(connection: sqlite3.Connection, table: str, **values: object) -> None:
    """Insert a row supplying only what the schema actually demands.

    Rows here exist to satisfy foreign keys, and this migration is not the place
    to encode which unrelated columns some other table happens to require. Reading
    the requirement out of the schema keeps the test about enrolment.
    """
    columns = dict(values)
    for row in connection.execute(f"PRAGMA table_info({table})"):
        name, kind, not_null, default = row[1], row[2].upper(), row[3], row[4]
        if name in columns or not not_null or default is not None:
            continue
        columns[name] = 0 if "INT" in kind or "REAL" in kind or "BOOL" in kind else ""
    placeholders = ", ".join("?" for _ in columns)
    # Table and column names come from the schema, not from any input.
    statement = f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders})"  # noqa: S608
    connection.execute(statement, tuple(columns.values()))


def test_the_site_flag_defaults_to_closed_on_an_existing_row(tmp_path: Path) -> None:
    database = tmp_path / "sites.db"
    _alembic(database, "upgrade", "agt2bulk3revoke")

    organization = str(uuid.uuid4())
    site = str(uuid.uuid4())
    with sqlite3.connect(database) as connection:
        _insert_minimal(connection, "organizations", id=organization, name="Org", slug="org")
        _insert_minimal(
            connection, "sites", id=site, organization_id=organization, name="HQ", code="HQ"
        )

    # A site that predates the feature must not acquire an open, unauthenticated
    # enrolment queue by being upgraded.
    _alembic(database, "upgrade", "head")
    with sqlite3.connect(database) as connection:
        (flag,) = connection.execute(
            "SELECT allow_open_enrollment FROM sites WHERE id = ?", (site,)
        ).fetchone()
    assert not flag
