"""Inventory-based CVE correlation: installed package/version -> findings."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from app.intelligence.software_cpe import (
    candidate_products,
    normalize_display_name,
    publisher_vendors,
    synthesize_cpe,
    windows_os_candidates,
)
from app.models.asset import Asset
from app.models.cve import CveProductIndex, CveRecord
from app.models.enums import AssetType, FindingType, Severity, SoftwareInventorySource
from app.models.organization import Organization
from app.models.site import Site
from app.models.software import SoftwareInventoryItem
from app.services.software_correlation import (
    correlate_asset_software,
    correlate_operating_system,
    correlate_software_items,
    resolve_product,
)
from sqlalchemy.ext.asyncio import AsyncSession

# A CVE affecting google chrome 120.0.0.0 <= v < 120.0.6099.200, shaped like NVD's.
CHROME_RANGE = {
    "vulnerable": True,
    "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
    "versionStartIncluding": "120.0.0.0",
    "versionEndExcluding": "120.0.6099.200",
}


async def _add_cve(
    session: AsyncSession,
    cve_id: str,
    cpe_matches: list[dict[str, object]],
    products: list[str],
    *,
    base_score: float | None = 8.8,
) -> None:
    session.add(
        CveRecord(
            cve_id=cve_id,
            cpe_matches_json=cpe_matches,
            cvss_v3_json={"baseScore": base_score} if base_score is not None else None,
            description=f"desc for {cve_id}",
        )
    )
    for product in products:
        session.add(CveProductIndex(product=product, cve_id=cve_id))
    await session.flush()


async def _asset(session: AsyncSession, organization: Organization) -> Asset:
    site = Site(
        organization_id=organization.id,
        name="Endpoint Lab",
        code=f"EP-{uuid.uuid4().hex[:6]}",
        timezone="UTC",
    )
    session.add(site)
    await session.flush()
    asset = Asset(
        organization_id=organization.id,
        site_id=site.id,
        canonical_name="laptop-4471",
        asset_type=AssetType.WORKSTATION,
    )
    session.add(asset)
    await session.flush()
    return asset


def _item(
    asset: Asset,
    *,
    name: str,
    version: str,
    publisher: str | None = None,
    architecture: str = "x64",
    package_key: str | None = None,
) -> SoftwareInventoryItem:
    now = datetime.now(UTC)
    return SoftwareInventoryItem(
        organization_id=asset.organization_id,
        site_id=asset.site_id,
        asset_id=asset.id,
        source=SoftwareInventorySource.WINRM,
        name=name,
        package_key=package_key or name.casefold(),
        version=version,
        architecture=architecture,
        publisher=publisher,
        first_seen_at=now,
        last_seen_at=now,
    )


# ---------------------------------------------------------------------------
# Display-name normalization (pure)
# ---------------------------------------------------------------------------


def test_normalize_strips_architecture_locale_and_trailing_version() -> None:
    assert normalize_display_name("Mozilla Firefox 121.0 (x64 en-US)") == "mozilla firefox"
    assert normalize_display_name("7-Zip 23.01 (x64)") == "7-zip"
    assert normalize_display_name("Notepad++ (64-bit x64)") == "notepad++"
    assert normalize_display_name("Google Chrome") == "google chrome"


def test_normalize_keeps_interior_digit_runs_that_carry_identity() -> None:
    # "2015-2022" is part of the product identity, not a trailing version.
    assert (
        normalize_display_name("Microsoft Visual C++ 2015-2022 Redistributable")
        == "microsoft visual c++ 2015-2022 redistributable"
    )


def test_publisher_vendors_drops_corporate_suffixes() -> None:
    assert publisher_vendors("Google LLC") == ["google"]
    assert publisher_vendors("Mozilla Corporation") == ["mozilla"]
    # A multi-word vendor yields the joined form first, then its leading token.
    assert publisher_vendors("Igor Pavlov") == ["igor_pavlov", "igor"]
    # Nothing but a corporate suffix carries no identity at all.
    assert publisher_vendors("Inc.") == []
    assert publisher_vendors(None) == []


def test_candidate_products_prefers_specific_then_vendor_stripped() -> None:
    # The vendor-stripped candidate is only offered when the publisher confirms
    # the leading token is in fact the vendor.
    assert candidate_products("Google Chrome", "Google LLC") == ["google_chrome", "chrome"]
    assert candidate_products("Google Chrome", None) == ["google_chrome"]


def test_candidate_products_rejects_generic_bare_tokens() -> None:
    # "Microsoft Office" would strip to the generic "office", which exists in the
    # CPE dictionary and would otherwise attach unrelated CVEs.
    assert "office" not in candidate_products("Microsoft Office", "Microsoft Corporation")


def test_candidate_products_uses_verified_alias_for_edge() -> None:
    # Chromium Edge is indexed as edge_chromium; the name cannot yield that.
    assert candidate_products("Microsoft Edge", "Microsoft Corporation")[0] == "edge_chromium"


def test_synthesize_cpe_shape() -> None:
    assert (
        synthesize_cpe("google", "chrome", "120.0.6099.109")
        == "cpe:2.3:a:google:chrome:120.0.6099.109:*:*:*:*:*:*:*"
    )
    assert synthesize_cpe("google", "chrome") == "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"


# ---------------------------------------------------------------------------
# Product resolution against the synced CPE vocabulary
# ---------------------------------------------------------------------------


async def test_resolve_product_requires_the_product_to_exist_in_the_index(
    db_session: AsyncSession,
) -> None:
    # Nothing seeded: a plausible name must still resolve to nothing.
    assert await resolve_product(db_session, name="Google Chrome", publisher="Google LLC") is None

    await _add_cve(db_session, "CVE-2024-0001", [CHROME_RANGE], ["chrome"])
    resolved = await resolve_product(db_session, name="Google Chrome", publisher="Google LLC")
    assert resolved is not None
    assert resolved.product == "chrome"
    assert resolved.vendor == "google"


async def test_resolve_product_without_publisher_has_no_vendor_to_enforce(
    db_session: AsyncSession,
) -> None:
    await _add_cve(db_session, "CVE-2024-0002", [CHROME_RANGE], ["google_chrome"])
    resolved = await resolve_product(db_session, name="Google Chrome", publisher=None)
    assert resolved is not None
    assert resolved.product == "google_chrome"
    assert resolved.vendor is None


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------


async def test_correlate_emits_finding_for_installed_version_in_range(
    db_session: AsyncSession, organization: Organization
) -> None:
    asset = await _asset(db_session, organization)
    await _add_cve(db_session, "CVE-2024-0100", [CHROME_RANGE], ["chrome"], base_score=9.6)
    item = _item(asset, name="Google Chrome", version="120.0.6099.109", publisher="Google LLC")

    summary = await correlate_software_items(db_session, items=[item])

    assert summary.items_seen == 1
    assert summary.items_resolved == 1
    assert summary.items_unresolved == 0
    assert len(summary.findings) == 1
    finding = summary.findings[0]
    assert finding.cve_ids == ["CVE-2024-0100"]
    assert finding.severity is Severity.CRITICAL
    assert finding.confidence == 90  # high: vendor+product CPE confirmed the match
    # Asset-scoped, not service-scoped: no reachable endpoint is implied.
    assert finding.target_ip is None
    assert finding.port is None
    assert finding.evidence["matched_product"] == "chrome"
    assert finding.evidence["installed_version"] == "120.0.6099.109"


async def test_correlate_skips_installed_version_outside_range(
    db_session: AsyncSession, organization: Organization
) -> None:
    asset = await _asset(db_session, organization)
    await _add_cve(db_session, "CVE-2024-0101", [CHROME_RANGE], ["chrome"])
    item = _item(asset, name="Google Chrome", version="121.0.6167.85", publisher="Google LLC")

    summary = await correlate_software_items(db_session, items=[item])

    assert summary.items_resolved == 1
    assert summary.findings == []


async def test_unconfirmed_vendor_is_reported_at_medium_not_suppressed(
    db_session: AsyncSession, organization: Organization
) -> None:
    """An unconfirmed vendor lowers confidence; it must not veto the match.

    A publisher string is rarely the CPE vendor ("Igor Pavlov" versus "7-zip"), so
    treating a mismatch as disproof would report most vulnerable software as clean
    — a far worse failure than an over-reported match an operator can triage. The
    uncertainty is recorded in the evidence instead.
    """
    asset = await _asset(db_session, organization)
    # A different vendor's product that happens to share the CPE product name.
    await _add_cve(
        db_session,
        "CVE-2024-0102",
        [
            {
                "vulnerable": True,
                "criteria": "cpe:2.3:a:someoneelse:chrome:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "1.0",
                "versionEndExcluding": "999.0",
            }
        ],
        ["chrome"],
    )
    item = _item(asset, name="Google Chrome", version="120.0.6099.109", publisher="Google LLC")

    summary = await correlate_software_items(db_session, items=[item])

    assert summary.items_resolved == 1
    assert len(summary.findings) == 1
    finding = summary.findings[0]
    assert finding.confidence == 60  # medium: version confirmed, vendor was not
    assert finding.evidence["matched_vendor"] is None


async def test_correlate_reports_unresolved_packages_as_missing_coverage(
    db_session: AsyncSession, organization: Organization
) -> None:
    asset = await _asset(db_session, organization)
    item = _item(asset, name="Contoso Timesheet Helper", version="4.2", publisher="Contoso Ltd")

    summary = await correlate_software_items(db_session, items=[item])

    assert summary.items_resolved == 0
    assert summary.items_unresolved == 1
    assert summary.unresolved_names == ["Contoso Timesheet Helper"]
    assert summary.findings == []


async def test_correlate_does_not_emit_low_confidence_product_only_matches(
    db_session: AsyncSession, organization: Organization
) -> None:
    asset = await _asset(db_session, organization)
    # No version constraint at all: product-only, which is low confidence.
    await _add_cve(
        db_session,
        "CVE-2024-0103",
        [{"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"}],
        ["chrome"],
    )
    item = _item(asset, name="Google Chrome", version="120.0.6099.109", publisher="Google LLC")

    summary = await correlate_software_items(db_session, items=[item])

    assert summary.findings == []


async def test_weakness_key_separates_architectures_of_one_package(
    db_session: AsyncSession, organization: Organization
) -> None:
    asset = await _asset(db_session, organization)
    await _add_cve(db_session, "CVE-2024-0104", [CHROME_RANGE], ["chrome"])
    items = [
        _item(
            asset,
            name="Google Chrome",
            version="120.0.6099.109",
            publisher="Google LLC",
            architecture="x64",
        ),
        _item(
            asset,
            name="Google Chrome",
            version="120.0.6099.109",
            publisher="Google LLC",
            architecture="x86",
        ),
    ]

    summary = await correlate_software_items(db_session, items=items)

    assert len(summary.findings) == 2
    keys = {f.weakness_key for f in summary.findings}
    assert len(keys) == 2  # one finding per architecture, neither deduped away


async def test_correlate_asset_software_excludes_removed_packages(
    db_session: AsyncSession, organization: Organization
) -> None:
    asset = await _asset(db_session, organization)
    await _add_cve(db_session, "CVE-2024-0105", [CHROME_RANGE], ["chrome"])
    present = _item(
        asset,
        name="Google Chrome",
        version="120.0.6099.109",
        publisher="Google LLC",
        package_key="google chrome",
    )
    gone = _item(
        asset,
        name="Google Chrome",
        version="120.0.6099.109",
        publisher="Google LLC",
        architecture="x86",
        package_key="google chrome x86",
    )
    gone.removed_at = datetime.now(UTC)
    db_session.add_all([present, gone])
    await db_session.flush()

    summary = await correlate_asset_software(
        db_session, organization_id=organization.id, asset_id=asset.id
    )

    assert summary.items_seen == 1
    assert len(summary.findings) == 1


# ---------------------------------------------------------------------------
# Operating-system build correlation
# ---------------------------------------------------------------------------

WINDOWS_RANGE = {
    "vulnerable": True,
    "criteria": "cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:*:*",
    "versionStartIncluding": "10.0.22631.0",
    "versionEndExcluding": "10.0.22631.4000",
}


def test_windows_os_candidates_prefer_the_release_then_the_product() -> None:
    assert windows_os_candidates("Windows 11 Pro 23H2") == ["windows_11_23h2", "windows_11"]
    # Editions do not affect exposure and are dropped.
    assert windows_os_candidates("Windows 11 Enterprise 23H2")[0] == "windows_11_23h2"
    # A Server year is product identity, not a trailing release.
    assert windows_os_candidates("Windows Server 2022") == ["windows_server_2022"]


def test_windows_os_candidates_refuse_over_broad_and_foreign_names() -> None:
    # "windows_server" alone would match every Server CVE ever published.
    assert "windows_server" not in windows_os_candidates("Windows Server 2022")
    # Another platform must yield nothing rather than a guess.
    for name in ("Ubuntu 24.04.1 LTS", "macOS Sonoma 14.5", "", "Debian GNU/Linux 12"):
        assert windows_os_candidates(name) == []


async def test_operating_system_build_in_range_becomes_a_missing_patch_finding(
    db_session: AsyncSession,
) -> None:
    await _add_cve(
        db_session, "CVE-2024-21338", [WINDOWS_RANGE], ["windows_11_23h2"], base_score=7.8
    )

    findings = await correlate_operating_system(
        db_session, name="Windows 11 Pro 23H2", version="10.0.22631.3737"
    )

    assert len(findings) == 1
    assert findings[0].finding_type is FindingType.MISSING_PATCH
    assert findings[0].cve_ids == ["CVE-2024-21338"]
    assert findings[0].evidence["reported_build"] == "10.0.22631.3737"
    assert findings[0].confidence == 90  # vendor and part confirmed


async def test_patched_build_reports_nothing(db_session: AsyncSession) -> None:
    await _add_cve(db_session, "CVE-2024-21339", [WINDOWS_RANGE], ["windows_11_23h2"])

    # Past the affected range: the update has been applied.
    findings = await correlate_operating_system(
        db_session, name="Windows 11 Pro 23H2", version="10.0.22631.4317"
    )

    assert findings == []


async def test_os_without_a_build_revision_correlates_nothing(
    db_session: AsyncSession,
) -> None:
    await _add_cve(db_session, "CVE-2024-21340", [WINDOWS_RANGE], ["windows_11_23h2"])

    # A bare build cannot distinguish patched from unpatched, so reporting on it
    # would be a guess either way.
    for version in (None, "", "10.0.22631"):
        assert await correlate_operating_system(
            db_session, name="Windows 11 Pro 23H2", version=version
        ) == []


async def test_os_correlation_rejects_a_different_vendors_product(
    db_session: AsyncSession,
) -> None:
    await _add_cve(
        db_session,
        "CVE-2024-99999",
        [
            {
                "vulnerable": True,
                "criteria": "cpe:2.3:o:someoneelse:windows_11_23h2:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "10.0.0.0",
                "versionEndExcluding": "99.0.0.0",
            }
        ],
        ["windows_11_23h2"],
    )

    findings = await correlate_operating_system(
        db_session, name="Windows 11 Pro 23H2", version="10.0.22631.3737"
    )

    assert findings == []


# ---------------------------------------------------------------------------
# Vendor grounding (regression: a guessed vendor used to veto every match)
# ---------------------------------------------------------------------------


async def test_publisher_that_is_not_the_cpe_vendor_still_correlates(
    db_session: AsyncSession, organization: Organization
) -> None:
    """The common shape: publisher string is nothing like the CPE vendor.

    NVD indexes 7-Zip under vendor "7-zip"; the registry publisher is "Igor
    Pavlov". Enforcing the guess rejected every match and reported vulnerable
    software as clean. This is the regression test for that.
    """
    asset = await _asset(db_session, organization)
    await _add_cve(
        db_session,
        "CVE-2024-0200",
        [
            {
                "vulnerable": True,
                "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "0",
                "versionEndExcluding": "24.00",
            }
        ],
        ["7-zip"],
    )
    item = _item(asset, name="7-Zip 23.01 (x64)", version="23.01", publisher="Igor Pavlov")

    summary = await correlate_software_items(db_session, items=[item])

    assert len(summary.findings) == 1, "a non-matching publisher must not veto the match"
    assert summary.findings[0].cve_ids == ["CVE-2024-0200"]


async def test_confirmed_vendor_reaches_high_confidence(
    db_session: AsyncSession, organization: Organization
) -> None:
    asset = await _asset(db_session, organization)
    await _add_cve(db_session, "CVE-2024-0201", [CHROME_RANGE], ["chrome"])
    item = _item(asset, name="Google Chrome", version="120.0.6099.109", publisher="Google LLC")

    summary = await correlate_software_items(db_session, items=[item])

    assert summary.findings[0].confidence == 90
    assert summary.findings[0].evidence["matched_vendor"] == "google"


async def test_package_without_a_publisher_is_not_correlated(
    db_session: AsyncSession, organization: Organization
) -> None:
    """An in-house tool sharing a name with a known product must not inherit its CVEs."""
    asset = await _asset(db_session, organization)
    await _add_cve(db_session, "CVE-2024-0202", [CHROME_RANGE], ["chrome"])
    item = _item(asset, name="Chrome", version="1.0", publisher=None)

    summary = await correlate_software_items(db_session, items=[item])

    assert summary.findings == []
    # Ambiguous, not clean — the coverage summary has to say so.
    assert summary.items_unresolved == 1
    assert summary.items_resolved == 0


# ---------------------------------------------------------------------------
# Windows OS regressions
# ---------------------------------------------------------------------------


def test_microsoft_prefixed_os_names_are_recognized() -> None:
    """WinRM reports Win32_OperatingSystem.Caption, which always leads with it."""
    assert windows_os_candidates("Microsoft Windows Server 2022 Standard") == [
        "windows_server_2022"
    ]
    assert windows_os_candidates("Microsoft Windows 11 Pro", "10.0.22631.3737") == [
        "windows_11"
    ]


def test_windows_11_is_not_correlated_as_windows_10() -> None:
    """Windows 11 still reports ProductName "Windows 10"; the build disambiguates."""
    assert windows_os_candidates("Windows 10 Pro 23H2", "10.0.22631.3737") == [
        "windows_11_23h2",
        "windows_11",
    ]
    # A genuine Windows 10 build stays Windows 10.
    assert windows_os_candidates("Windows 10 Pro 22H2", "10.0.19045.4046") == [
        "windows_10_22h2",
        "windows_10",
    ]


async def test_os_without_an_update_revision_is_not_correlated(
    db_session: AsyncSession,
) -> None:
    """A three-component build satisfies almost every range bound.

    WinRM reports exactly that shape, so correlating it would emit a flood of
    unfounded criticals on every credentialed Windows host.
    """
    await _add_cve(db_session, "CVE-2024-0300", [WINDOWS_RANGE], ["windows_11_23h2"])

    assert await correlate_operating_system(
        db_session, name="Windows 11 Pro 23H2", version="10.0.22631"
    ) == []
