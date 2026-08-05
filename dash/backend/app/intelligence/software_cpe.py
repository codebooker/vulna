"""Map installed-software identity onto the CPE product vocabulary.

Inventory collectors report software the way its vendor chose to display it
("Google Chrome", "Mozilla Firefox 121.0 (x64 en-US)", "7-Zip 23.01 (x64)"),
while CVEs are indexed under CPE product names ("chrome", "firefox", "7-zip").
Bridging the two is the whole difficulty of inventory-based correlation, and a
wrong bridge is worse than no bridge: it attributes one vendor's vulnerabilities
to another vendor's software and quietly destroys trust in every finding.

So the bridge here is *grounded*, not guessed. Candidate product tokens are
derived from the display name and then confirmed against the CPE product
vocabulary Vulna has actually synced (``cve_product_index``), which means a
candidate can only ever name a product NVD itself knows. The publisher, when
reported, supplies the vendor used to reject a same-product/different-vendor
match. A package whose product cannot be confirmed yields no candidate and
therefore no finding: it is reported as missing coverage, never as a
vulnerability.

Nothing in this module reaches the database; callers resolve candidates against
the index. That keeps the string handling pure and directly testable.
"""

from __future__ import annotations

import re

# Parenthesized trailers are display noise in practice — architecture, locale,
# or bit-width ("(x64)", "(64-bit x64)", "(en-US)"), never product identity.
_PARENTHESIZED = re.compile(r"\([^)]*\)")
# Collapse any run of whitespace left behind by the removals above.
_WHITESPACE = re.compile(r"\s+")
# A purely numeric token, optionally separated ("23.01", "121.0", "2015-2022").
# Requiring the whole token to be digits and separators is what keeps a product
# whose name merely begins with a digit ("7-Zip") from being stripped away.
_VERSION_TOKEN = re.compile(r"^\d[\d._-]*$")
# Corporate suffixes carry no vendor identity and differ between releases of the
# same product ("Google LLC" vs "Google Inc.").
_PUBLISHER_SUFFIXES = frozenset(
    {
        "llc",
        "l.l.c.",
        "inc",
        "inc.",
        "incorporated",
        "corp",
        "corp.",
        "corporation",
        "co",
        "co.",
        "company",
        "ltd",
        "ltd.",
        "limited",
        "gmbh",
        "ag",
        "ab",
        "as",
        "sa",
        "s.a.",
        "srl",
        "bv",
        "b.v.",
        "nv",
        "n.v.",
        "oy",
        "plc",
        "pty",
        "llp",
        "team",
        "project",
        "software",
        "systems",
        "technologies",
        "the",
    }
)
# Tokens too generic to identify a product on their own. Each of these exists in
# the CPE dictionary as some vendor's product, so accepting one as a bare
# candidate would attach unrelated CVEs to anything whose display name happens to
# end in that word.
_GENERIC_PRODUCT_TOKENS = frozenset(
    {
        "agent",
        "base",
        "client",
        "common",
        "components",
        "core",
        "desktop",
        "driver",
        "drivers",
        "edition",
        "engine",
        "extension",
        "extensions",
        "framework",
        "helper",
        "host",
        "library",
        "manager",
        "module",
        "office",
        "package",
        "platform",
        "player",
        "plugin",
        "redistributable",
        "runtime",
        "sdk",
        "server",
        "service",
        "services",
        "setup",
        "shared",
        "suite",
        "support",
        "system",
        "tool",
        "tools",
        "update",
        "updater",
        "updates",
        "utilities",
        "utility",
        "viewer",
        "web",
    }
)
# Display names whose CPE product genuinely cannot be derived from the name.
# Every entry must be verified against the NVD CPE dictionary before it is added,
# and each is still confirmed against the local product index before use — a
# stale entry therefore degrades to "no match", never to a wrong match.
_PRODUCT_ALIASES: dict[str, str] = {
    # Chromium-based Edge is indexed separately from the legacy EdgeHTML browser.
    "microsoft edge": "edge_chromium",
    "adobe acrobat reader dc": "acrobat_reader_dc",
    "adobe acrobat dc": "acrobat_dc",
    "mozilla firefox esr": "firefox_esr",
}
_MINIMUM_CANDIDATE_LENGTH = 3


def normalize_display_name(name: str) -> str:
    """Reduce a vendor display name to its stable product portion.

    Removes parenthesized architecture/locale trailers and trailing
    version-like tokens, both of which change between releases of the same
    product and would otherwise defeat any lookup.
    """
    text = _PARENTHESIZED.sub(" ", name)
    text = _WHITESPACE.sub(" ", text).strip().casefold()
    tokens = text.split(" ")
    # Drop trailing version-ish tokens ("7-zip 23.01", "firefox 121.0"). Only
    # trailing ones: a digit run inside the name is often part of the identity
    # ("visual c++ 2015-2022 redistributable", "python 3").
    while tokens and _VERSION_TOKEN.match(tokens[-1]):
        tokens.pop()
    return " ".join(tokens).strip(" -_.")


def publisher_vendors(publisher: str | None) -> list[str]:
    """Candidate CPE vendor tokens for a reported publisher, most specific first.

    Returns an empty list when the publisher is absent or carries no identity
    beyond a corporate suffix, in which case the caller must not enforce a
    vendor at all rather than enforce a guess.
    """
    if not publisher:
        return []
    text = _PARENTHESIZED.sub(" ", publisher)
    text = _WHITESPACE.sub(" ", text).strip().casefold()
    tokens = [t.strip(",.") for t in text.split(" ") if t.strip(",.")]
    meaningful = [t for t in tokens if t not in _PUBLISHER_SUFFIXES]
    if not meaningful:
        return []
    candidates: list[str] = []
    full = "_".join(meaningful)
    if len(full) >= _MINIMUM_CANDIDATE_LENGTH:
        candidates.append(full)
    first = meaningful[0]
    if first != full and len(first) >= _MINIMUM_CANDIDATE_LENGTH:
        candidates.append(first)
    return candidates


def candidate_products(name: str, publisher: str | None = None) -> list[str]:
    """Candidate CPE product tokens for a package, most specific first.

    The caller confirms each candidate against the synced CPE product index and
    uses the first that exists, so ordering is what makes "google chrome" prefer
    a hypothetical ``google_chrome`` over the broader ``chrome``.
    """
    normalized = normalize_display_name(name)
    if not normalized:
        return []

    alias = _PRODUCT_ALIASES.get(normalized)
    candidates: list[str] = [] if alias is None else [alias]

    tokens = normalized.split(" ")
    full = "_".join(tokens)
    if len(full) >= _MINIMUM_CANDIDATE_LENGTH and full not in candidates:
        candidates.append(full)

    # A display name usually leads with the vendor ("Google Chrome", "Mozilla
    # Firefox"); the CPE product typically does not. Drop that leading token when
    # the publisher confirms it is the vendor, so "chrome" becomes reachable
    # without inventing a vendor-stripped candidate for every package.
    vendors = set(publisher_vendors(publisher))
    if len(tokens) > 1 and tokens[0] in vendors:
        remainder = "_".join(tokens[1:])
        if (
            len(remainder) >= _MINIMUM_CANDIDATE_LENGTH
            and remainder not in _GENERIC_PRODUCT_TOKENS
            and remainder not in candidates
        ):
            candidates.append(remainder)

    return [c for c in candidates if c not in _GENERIC_PRODUCT_TOKENS]


def synthesize_cpe(vendor: str, product: str, version: str | None = None) -> str:
    """Build the CPE 2.3 application URI that identifies an installed package.

    Supplying this to :func:`app.intelligence.matching.match_confidence` is what
    makes the vendor authoritative: a CVE indexed under the same product but a
    different vendor is rejected instead of reported.
    """
    return f"cpe:2.3:a:{vendor}:{product}:{version or '*'}:*:*:*:*:*:*:*"
