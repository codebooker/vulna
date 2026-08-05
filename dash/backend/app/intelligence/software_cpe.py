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

# CPE parts. An operating system is indexed under "o" and an application under
# "a"; claiming the wrong one matches nothing rather than matching loosely.
PART_APPLICATION = "a"
PART_OPERATING_SYSTEM = "o"

# The vendor for every Windows product, used to reject a same-named product from
# another vendor.
MICROSOFT_VENDOR = "microsoft"


def _strip_display_noise(name: str) -> str:
    """Remove parenthesized trailers and fold case and whitespace.

    Shared by product and operating-system normalization. It stops short of
    dropping trailing numbers, because whether a trailing number is a version or
    part of the identity depends on what is being named.
    """
    text = _PARENTHESIZED.sub(" ", name)
    return _WHITESPACE.sub(" ", text).strip().casefold()


def normalize_display_name(name: str) -> str:
    """Reduce a vendor display name to its stable product portion.

    Removes parenthesized architecture/locale trailers and trailing
    version-like tokens, both of which change between releases of the same
    product and would otherwise defeat any lookup.
    """
    tokens = _strip_display_noise(name).split(" ")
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


def _build_number(version: str | None) -> int:
    """The build component of a Windows version like ``10.0.22631.3737``."""
    if not version:
        return 0
    parts = version.split(".")
    if len(parts) < 3 or not parts[2].isdigit():
        return 0
    return int(parts[2])


def windows_build_is_correlatable(version: str | None) -> bool:
    """Whether a Windows version is precise enough to correlate against.

    A version without the update build revision — "10.0.20348", which is what the
    WinRM collector reports — compares as *lower* than every revision of the same
    build, so it satisfies essentially every ranged Windows CVE ever published.
    Correlating it would emit hundreds of critical findings per host, all of them
    unfounded. Four components are required.
    """
    if not version:
        return False
    parts = version.split(".")
    return len(parts) >= 4 and all(part.isdigit() for part in parts[:4])


def synthesize_cpe(
    vendor: str, product: str, version: str | None = None, *, part: str = PART_APPLICATION
) -> str:
    """Build the CPE 2.3 URI that identifies installed software.

    Supplying this to :func:`app.intelligence.matching.match_confidence` is what
    makes the vendor authoritative: a CVE indexed under the same product but a
    different vendor is rejected instead of reported. The part matters as much —
    an operating system is indexed under ``o``, and matching would silently find
    nothing if it were claimed as an application.
    """
    return f"cpe:2.3:{part}:{vendor}:{product}:{version or '*'}:*:*:*:*:*:*:*"


# Edition words distinguish a licence, not a vulnerability: Windows 11 Pro and
# Windows 11 Home share a build and share its CVEs. CPE product names carry the
# release ("windows_11_23h2"), never the edition.
_WINDOWS_EDITIONS = frozenset(
    {
        "home",
        "pro",
        "professional",
        "enterprise",
        "education",
        "ultimate",
        "starter",
        "business",
        "workstation",
        "workstations",
        "n",
        "kn",
        "single",
        "language",
        "core",
        "s",
        "iot",
        "ltsc",
        "ltsb",
        "datacenter",
        "standard",
        "essentials",
        "foundation",
        "hyper-v",
        "for",
        "and",
        "the",
        "edition",
        "x64",
        "x86",
        "64-bit",
        "32-bit",
        "microsoft",
    }
)
# A Windows feature release, e.g. "23H2" or "1809".
_WINDOWS_RELEASE = re.compile(r"^(?:\d{2}h[12]|\d{4})$")
# A four-digit servicing year, as used by the LTSC editions.
_SERVICING_YEAR = re.compile(r"^\d{4}$")


# Windows 11 never updated the registry ProductName — it still reads "Windows 10".
# The build number is the only reliable discriminator, and 22000 is where 11 began.
_WINDOWS_11_MIN_BUILD = 22000


def windows_os_candidates(name: str, version: str | None = None) -> list[str]:
    """Candidate CPE product tokens for a reported Windows OS name, specific first.

    ``"Windows 11 Pro 23H2"`` yields ``windows_11_23h2`` then ``windows_11``: the
    release-qualified product when NVD indexes one, and the bare product
    otherwise. Editions are dropped because they do not affect exposure.

    Returns an empty list for anything that does not look like Windows. Guessing a
    product for an unrecognized OS string would attribute another platform's
    vulnerabilities to this host.
    """
    # Not normalize_display_name: that drops a trailing number as a version, and
    # for an OS the trailing number is often the identity ("Windows Server 2022").
    # Strip editions *before* testing for Windows: WinRM reports
    # Win32_OperatingSystem.Caption, which always begins "Microsoft Windows", and
    # testing the raw string would discard every credentialed Windows host.
    tokens = [
        t for t in _strip_display_noise(name).split(" ") if t and t not in _WINDOWS_EDITIONS
    ]
    if not tokens or tokens[0] != "windows":
        return []
    release = ""
    if _WINDOWS_RELEASE.match(tokens[-1]) and len(tokens) > 1:
        # Only a trailing token is a release. "Windows Server 2022" ends in what
        # looks like one but is part of the product identity, so the base product
        # below keeps it either way.
        release = tokens[-1]
        base_tokens = tokens[:-1]
    else:
        base_tokens = tokens

    # A servicing year is not product identity on client Windows: "Windows 10
    # Enterprise LTSC 2024" is the 2024 servicing branch of Windows 10, indexed
    # as plain windows_10. On Windows Server the year *is* the product
    # ("Windows Server 2022"), so this only applies when the second token is the
    # client version number.
    if len(base_tokens) > 1 and base_tokens[1] in ("10", "11"):
        base_tokens = base_tokens[:2] + [
            t for t in base_tokens[2:] if not _SERVICING_YEAR.match(t)
        ]

    base = "_".join(base_tokens)
    # Correct "windows_10" to "windows_11" when the build says so, or every
    # Windows 11 host correlates against the wrong product and reports nothing.
    # Microsoft never updated the registry ProductName, and the LTSC editions
    # compound it: build 26100 ships as "Windows 10 Enterprise LTSC 2024" but is
    # Windows 11 24H2.
    if base == "windows_10" and _build_number(version) >= _WINDOWS_11_MIN_BUILD:
        base = "windows_11"
    candidates: list[str] = []
    if release and base:
        candidates.append(f"{base}_{release}")
    if base:
        candidates.append(base)
    # "Windows Server 2022" reduces to windows_server_2022 via the base path, but
    # a release-stripped "windows_server" would match every Server CVE ever
    # published, so never offer it alone.
    return [c for c in candidates if c != "windows_server"]
