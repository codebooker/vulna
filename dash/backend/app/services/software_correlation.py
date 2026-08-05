"""Correlate materialized software inventory to known CVEs.

Service-based correlation (:mod:`app.services.cve_correlation`) can only see what
listens on a port. Most of an endpoint's real attack surface — browsers, readers,
runtimes, archivers — never listens on anything, so it is invisible to discovery
no matter how the host firewall is configured. This module closes that gap: it
takes the software inventory an authenticated collector or a host agent reported
and turns confident version matches into findings.

The confidence rules are deliberately identical to the service path. Only
*medium* and *high* matches become findings; a product-only match with no
confirmed version is *low* and must never be presented as a confirmed
vulnerability. Severity and CVSS selection are imported from the service path
rather than restated, so the two can never drift apart.

Product identity is resolved by :mod:`app.intelligence.software_cpe`, which can
only name products present in the synced CPE vocabulary. Packages it cannot
resolve are counted and sampled in the returned summary so missing coverage is
visible rather than silently absent.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.intelligence.matching import match_confidence, parse_cpe
from app.intelligence.software_cpe import (
    MICROSOFT_VENDOR,
    PART_OPERATING_SYSTEM,
    candidate_products,
    publisher_vendors,
    synthesize_cpe,
    windows_build_is_correlatable,
    windows_os_candidates,
)
from app.models.cve import CveProductIndex, CveRecord
from app.models.enums import FindingType, MatchConfidence
from app.models.software import SoftwareInventoryItem
from app.services.cve_correlation import (
    CONFIDENCE_SCORE,
    EMITTED_CONFIDENCES,
    best_cvss,
    lookup_cves_by_product,
    severity_from_score,
)
from app.services.findings import ParsedFinding

# The scanner name recorded on inventory-derived findings. It is part of the
# canonical dedup key, so it must stay stable across releases.
SCANNER_NAME = "software-correlation"

# How many distinct unresolved package names the summary reports. Enough to act
# on, bounded so a fleet-wide sweep cannot accumulate an unbounded list.
_UNRESOLVED_SAMPLE_LIMIT = 20


@dataclass
class ResolvedProduct:
    """The CPE identity resolved for an installed package."""

    product: str
    vendor: str | None


@dataclass
class SoftwareCorrelationSummary:
    """Findings plus the coverage context needed to trust them."""

    items_seen: int = 0
    items_resolved: int = 0
    items_unresolved: int = 0
    findings: list[ParsedFinding] = field(default_factory=list)
    # A bounded sample of display names whose CPE product could not be resolved.
    # These are not "clean" — they are simply uncorrelated.
    unresolved_names: list[str] = field(default_factory=list)


class _ProductCache:
    """Per-run memo for the two lookups that dominate a fleet-wide sweep.

    A homogeneous fleet repeats the same few hundred display names thousands of
    times; without memoization each repeat costs two queries.
    """

    def __init__(self) -> None:
        self.known: dict[str, bool] = {}
        self.records: dict[str, list[CveRecord]] = {}
        self.resolved: dict[tuple[str, str], ResolvedProduct | None] = {}


async def _product_is_known(session: AsyncSession, product: str, cache: _ProductCache) -> bool:
    """Whether the synced CPE vocabulary contains this product at all.

    Distinguishing "NVD does not know this product" from "this product has no
    cached CVEs" is what makes the unresolved count in the summary honest.
    """
    if product not in cache.known:
        cache.known[product] = (
            await session.scalar(
                select(CveProductIndex.product).where(CveProductIndex.product == product).limit(1)
            )
        ) is not None
    return cache.known[product]


async def resolve_product(
    session: AsyncSession,
    *,
    name: str,
    publisher: str | None,
    cache: _ProductCache | None = None,
) -> ResolvedProduct | None:
    """Resolve a package's display name to a CPE product present in the index.

    Returns ``None`` when no candidate is confirmed, which the caller must treat
    as "not correlated" rather than "not vulnerable".
    """
    cache = cache or _ProductCache()
    memo_key = (name.casefold(), (publisher or "").casefold())
    if memo_key in cache.resolved:
        return cache.resolved[memo_key]

    vendors = publisher_vendors(publisher)
    resolved: ResolvedProduct | None = None
    for candidate in candidate_products(name, publisher):
        if await _product_is_known(session, candidate, cache):
            resolved = ResolvedProduct(product=candidate, vendor=vendors[0] if vendors else None)
            break
    cache.resolved[memo_key] = resolved
    return resolved


def _finding_from_cve(
    cve: CveRecord,
    item: SoftwareInventoryItem,
    resolved: ResolvedProduct,
    confidence: MatchConfidence,
) -> ParsedFinding:
    score, vector = best_cvss(cve)
    title = f"{cve.cve_id} affects {item.name} {item.version}".strip()
    remediation = (
        f"Update {item.name} to a release that is not affected by {cve.cve_id} "
        f"(the installed version is {item.version}). Review the linked advisories "
        "for the fixed version and any interim mitigations."
    )
    return ParsedFinding(
        scanner=SCANNER_NAME,
        # Two packages on one asset can be affected by the same CVE (a 32- and a
        # 64-bit install, say), so the package identity has to be part of the
        # per-weakness discriminator or one would dedup the other away.
        weakness_key=f"{item.package_key}|{item.architecture.casefold()}|{cve.cve_id}",
        finding_type=FindingType.VULNERABILITY,
        title=title,
        severity=severity_from_score(score),
        # Inventory findings describe software on an asset, not a reachable
        # endpoint. Leaving these unset is what makes the finding asset-scoped.
        target_ip=None,
        port=None,
        description=cve.description,
        cvss_score=score,
        cvss_vector=vector,
        cve_ids=[cve.cve_id],
        cwe_ids=list(cve.cwe_ids_json),
        references=list(cve.references_json),
        remediation=remediation,
        confidence=CONFIDENCE_SCORE[confidence],
        evidence={
            "package_name": item.name,
            "package_key": item.package_key,
            "architecture": item.architecture,
            "installed_version": item.version,
            "matched_product": resolved.product,
            "matched_vendor": resolved.vendor,
            "match_confidence": confidence.value,
            "inventory_source": item.source.value,
            "source": "software-inventory CVE correlation",
        },
    )


def vendors_for_product(records: list[CveRecord], product: str) -> set[str]:
    """The vendors NVD associates with a CPE product, taken from the CVEs themselves.

    ``cve_product_index`` stores no vendor, so this is the only place the vendor
    can be grounded in real data rather than inferred from a publisher string.
    """
    vendors: set[str] = set()
    for cve in records:
        for match in cve.cpe_matches_json:
            if not isinstance(match, dict):
                continue
            cpe = parse_cpe(str(match.get("criteria", "")))
            if cpe is not None and cpe.product == product and cpe.vendor not in ("*", "-", ""):
                vendors.add(cpe.vendor)
    return vendors


def resolve_vendor(
    publisher_candidates: list[str], nvd_vendors: set[str]
) -> tuple[str | None, bool]:
    """Decide which vendor, if any, may be enforced against a product's CVEs.

    Returns ``(vendor_to_enforce, may_correlate)``.

    The publisher is *evidence*, never an assertion. Enforcing an unconfirmed
    guess is worse than not enforcing one: a publisher string almost never equals
    the CPE vendor ("Igor Pavlov" versus "7-zip", "Apache Software Foundation"
    versus "apache"), and a mismatched vendor causes ``match_confidence`` to reject
    every match — silently reporting vulnerable software as clean.

    So the publisher is used only when it *confirms* a vendor NVD actually
    publishes this product under. Otherwise the decision falls to whether the
    product name is ambiguous:

    * confirmed — enforce it, and the match can reach high confidence;
    * unconfirmed but exactly one vendor publishes the product — correlate without
      enforcing a vendor, because there is no ambiguity to resolve;
    * unconfirmed and several vendors publish it — refuse, since picking one would
      attribute another vendor's vulnerabilities;
    * no publisher at all — refuse. A registry entry with no publisher is too weak
      to attribute CVEs to, and an in-house tool sharing a name with a known
      product is exactly how a false critical gets manufactured.
    """
    if not publisher_candidates:
        return None, False
    confirmed = [vendor for vendor in publisher_candidates if vendor in nvd_vendors]
    if confirmed:
        return confirmed[0], True
    if len(nvd_vendors) == 1:
        return None, True
    return None, False


async def correlate_software_items(
    session: AsyncSession,
    *,
    items: list[SoftwareInventoryItem],
) -> SoftwareCorrelationSummary:
    """Emit findings for the confident CVE matches of every installed package."""
    summary = SoftwareCorrelationSummary(items_seen=len(items))
    cache = _ProductCache()
    unresolved_seen: set[str] = set()

    for item in items:
        resolved = await resolve_product(
            session, name=item.name, publisher=item.publisher, cache=cache
        )
        def record_unresolved(name: str) -> None:
            summary.items_unresolved += 1
            key = name.casefold()
            if key not in unresolved_seen and len(unresolved_seen) < _UNRESOLVED_SAMPLE_LIMIT:
                unresolved_seen.add(key)
                summary.unresolved_names.append(name)

        if resolved is None:
            record_unresolved(item.name)
            continue

        if resolved.product not in cache.records:
            cache.records[resolved.product] = await lookup_cves_by_product(
                session, resolved.product
            )
        records = cache.records[resolved.product]

        # Ground the vendor in the CVE data before letting it veto anything.
        vendor, may_correlate = resolve_vendor(
            publisher_vendors(item.publisher), vendors_for_product(records, resolved.product)
        )
        if not may_correlate:
            # Ambiguous rather than clean. Counting it as unresolved is what keeps
            # the coverage summary honest — reporting it as correlated-with-no-CVEs
            # would present an unanswered question as a clean bill of health.
            record_unresolved(item.name)
            continue
        summary.items_resolved += 1

        # A confirmed vendor is worth enforcing, and lifts the match to high
        # confidence. An unconfirmed one is not supplied at all, because rejecting
        # every match on a guessed vendor reports vulnerable software as clean.
        resolved = ResolvedProduct(product=resolved.product, vendor=vendor)
        item_cpe = (
            synthesize_cpe(vendor, resolved.product, item.version) if vendor else None
        )
        for cve in records:
            confidence = match_confidence(
                cve.cpe_matches_json,
                product=resolved.product,
                version=item.version,
                service_cpe=item_cpe,
            )
            if confidence in EMITTED_CONFIDENCES:
                summary.findings.append(_finding_from_cve(cve, item, resolved, confidence))

    return summary


def _finding_from_os_cve(
    cve: CveRecord,
    name: str,
    version: str,
    product: str,
    confidence: MatchConfidence,
) -> ParsedFinding:
    score, vector = best_cvss(cve)
    return ParsedFinding(
        scanner=SCANNER_NAME,
        # Scoped to the operating system rather than a package, so an OS finding
        # and a package finding for the same CVE stay distinct.
        weakness_key=f"os|{product}|{cve.cve_id}",
        # An affected build is an unapplied security update, which is what this
        # finding type has always meant.
        finding_type=FindingType.MISSING_PATCH,
        title=f"{cve.cve_id} affects {name} {version}".strip(),
        severity=severity_from_score(score),
        target_ip=None,
        port=None,
        description=cve.description,
        cvss_score=score,
        cvss_vector=vector,
        cve_ids=[cve.cve_id],
        cwe_ids=list(cve.cwe_ids_json),
        references=list(cve.references_json),
        remediation=(
            f"Apply the Microsoft security update that resolves {cve.cve_id}. "
            f"The reported build is {version}; the update raises it past the "
            "affected range. Review the linked advisory for the specific update."
        ),
        confidence=CONFIDENCE_SCORE[confidence],
        evidence={
            "operating_system": name,
            "reported_build": version,
            "matched_product": product,
            "matched_vendor": MICROSOFT_VENDOR,
            "match_confidence": confidence.value,
            "source": "operating-system build correlation",
        },
    )


async def correlate_operating_system(
    session: AsyncSession,
    *,
    name: str | None,
    version: str | None,
) -> list[ParsedFinding]:
    """Emit findings for CVEs affecting the reported operating-system build.

    This is what makes an unpatched Windows host visible. The build revision is
    the only thing that separates a patched release from an unpatched one, so a
    version without it correlates nothing rather than matching the whole release.

    Only Windows is resolved today. Another platform's OS string yields no
    candidate, because guessing one would attribute the wrong vulnerabilities.
    """
    if not name or not version:
        return []
    if not windows_build_is_correlatable(version):
        # A build without its update revision compares below every revision of the
        # same build, so it would satisfy nearly every ranged Windows CVE. Silence
        # is correct here; a flood of unfounded criticals is not.
        return []
    cache = _ProductCache()
    findings: list[ParsedFinding] = []
    for candidate in windows_os_candidates(name, version):
        if not await _product_is_known(session, candidate, cache):
            continue
        records = await lookup_cves_by_product(session, candidate)
        if not records:
            # Known to the vocabulary but with nothing cached for it yet; the
            # broader product may still have records, so keep looking.
            continue
        os_cpe = synthesize_cpe(
            MICROSOFT_VENDOR, candidate, version, part=PART_OPERATING_SYSTEM
        )
        for cve in records:
            confidence = match_confidence(
                cve.cpe_matches_json,
                product=candidate,
                version=version,
                service_cpe=os_cpe,
            )
            if confidence in EMITTED_CONFIDENCES:
                findings.append(
                    _finding_from_os_cve(cve, name, version, candidate, confidence)
                )
        # The most specific product that NVD knows wins. Falling through to the
        # broader one as well would report every CVE twice.
        break
    return findings


async def correlate_asset_software(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
) -> SoftwareCorrelationSummary:
    """Correlate the software currently installed on one asset.

    Removed packages are excluded: a package that is gone cannot be exploited,
    and its findings are resolved by the ordinary verification path.
    """
    items = list(
        (
            await session.execute(
                select(SoftwareInventoryItem).where(
                    SoftwareInventoryItem.organization_id == organization_id,
                    SoftwareInventoryItem.asset_id == asset_id,
                    SoftwareInventoryItem.removed_at.is_(None),
                )
            )
        ).scalars()
    )
    return await correlate_software_items(session, items=items)
