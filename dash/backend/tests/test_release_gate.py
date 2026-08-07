"""Meta-tests for the Phase 32 release gate and support matrix.

These guard the release-qualification machinery itself: the release-blocking
regression suite must keep covering the security-critical domains, and the
published support matrix must stay well-formed. They are not themselves part of
the gate (removing a marker must fail *this* test regardless).
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

# tests/ -> backend/ -> dash/ -> repo root
REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND = REPO_ROOT / "dash" / "backend"

# Every security-critical module the release gate must cover (Phase 32 acceptance:
# setup, target enforcement, job signatures, cancellation, restore, authorization,
# plus relay egress and fail-closed deletion).
REQUIRED_GATE_MODULES = [
    "test_enrollment.py",
    "test_probe_status.py",
    "test_scopes.py",
    "test_scope_validation.py",
    "test_signing.py",
    "test_policy.py",
    "test_jobs.py",
    "test_isolation.py",
    "test_rbac.py",
    "test_auth.py",
    "test_backup_center.py",
    "test_relay.py",
    "test_maintenance.py",
    "test_experience.py",
    "test_user_lifecycle.py",
    "test_sessions.py",
    "test_mfa.py",
    "test_sso.py",
    "test_scim.py",
    "test_authorization.py",
    "test_background_tasks.py",
    "test_asset_context.py",
    "test_explainable_risk.py",
    "test_authenticated_inventory.py",
    "test_phase42_migration.py",
    "test_sla_ticketing.py",
    "test_phase43_migration.py",
    "test_ticket_github.py",
    "test_ticket_gitlab.py",
    "test_ticket_glpi.py",
    "test_ticket_jira.py",
    "test_ticket_generic.py",
    "test_passive_inventory.py",
    "test_inventory_generic_api.py",
    "test_inventory_csv.py",
    "test_inventory_dhcp.py",
    "test_inventory_dns.py",
    "test_inventory_active_directory.py",
    "test_inventory_entra.py",
    "test_inventory_unifi.py",
    "test_inventory_vcenter.py",
    "test_inventory_proxmox.py",
    "test_inventory_xcpng.py",
    "test_inventory_aws.py",
    "test_inventory_azure.py",
    "test_inventory_google_cloud.py",
    "test_phase44_migration.py",
    "test_phase44_csv_migration.py",
]


def test_release_gate_marker_registered() -> None:
    config = tomllib.loads((BACKEND / "pyproject.toml").read_text())
    markers = config["tool"]["pytest"]["ini_options"]["markers"]
    assert any(m.startswith("release_gate:") for m in markers)


def test_every_required_module_is_in_the_gate() -> None:
    for name in REQUIRED_GATE_MODULES:
        text = (BACKEND / "tests" / name).read_text()
        assert "pytestmark = pytest.mark.release_gate" in text, (
            f"{name} must carry the release_gate mark; it is release-blocking."
        )


def test_release_gate_script_runs_the_marked_suite() -> None:
    script = (REPO_ROOT / "deploy" / "release" / "release_gate.sh").read_text()
    assert "-m release_gate" in script
    assert "Do not promote" in script  # fail path is explicit


def test_support_matrix_is_well_formed() -> None:
    matrix = json.loads((REPO_ROOT / "deploy" / "release" / "support-matrix.json").read_text())
    for key in (
        "linux_distributions",
        "container_runtime",
        "architectures",
        "single_host_resource_tiers",
        "browsers",
        "compatibility",
        "endpoint_support",
        "agent_platforms",
        "scanners",
        "release_channels",
    ):
        assert key in matrix, f"support matrix missing '{key}'"
    assert set(matrix["architectures"]) == {"amd64", "arm64"}
    # VulnaAgent is a native Windows service, so the blanket "no Windows service"
    # assertion no longer holds. What this gate was actually protecting — that no
    # Scout or Relay is claimed for Windows or macOS — is asserted directly.
    assert matrix["endpoint_support"]["native_windows_scout_relay_service"] is False
    assert matrix["endpoint_support"]["native_macos_service"] is False
    # The agent must not be advertised as generally available while its package
    # has never been built. Overclaiming platform support is exactly what this
    # file exists to catch.
    assert matrix["agent_platforms"], "support matrix declares no agent platforms"
    for platform in matrix["agent_platforms"]:
        assert platform["tier"] == "pre-release", (
            f"{platform['name']} is claimed beyond pre-release"
        )
    assert {c["channel"] for c in matrix["release_channels"]} == {"stable", "maintenance"}


def test_capability_matrix_does_not_claim_production_readiness() -> None:
    text = (REPO_ROOT / "docs" / "capabilities.md").read_text().lower()
    assert "pre-1.0 software" in text
    for capability in (
        "remote vulnascout",
        "vulnarelay",
        "authenticated software inventory",
        "passive inventory connectors",
        "reports and exports",
        "oidc and saml sso",
        "scim 2.0 provisioning",
        "backup, restore, update, and rollback",
    ):
        assert capability in text
    for phase in range(34, 45):
        assert f"phase {phase}" not in text
