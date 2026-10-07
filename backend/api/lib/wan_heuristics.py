"""
Shared heuristic for auto-detecting WAN/untrusted zones or interfaces by name.

Used only by batch assessment runs, where there's no human in the loop to
manually mark untrusted zones/interfaces via the review screen. Single-file
runs through the UI still let the user pick zones explicitly and should NOT
use this — this is a best-effort fallback for scale, not a replacement for
manual review accuracy.

Deliberately excludes 'dmz' — DMZ zones sit between trusted and WAN and
routinely have legitimate rules that would false-positive on WAN-only checks
(e.g. missing URL-filtering profile) if DMZ were treated as untrusted.
"""

WAN_NAME_KEYWORDS = [
    "untrust",
    "outside",
    "wan",
    "internet",
    "external",
    "extranet",
    "public",
]


def guess_wan_zones(zone_names: list[str]) -> list[str]:
    """
    Given a list of zone/interface names from a parsed config, return the
    subset whose name contains one of the WAN_NAME_KEYWORDS (case-insensitive
    substring match). Used as the default "untrusted zones" selection for
    batch-mode assessments where no manual zone review step occurs.
    """
    matches = []
    for name in zone_names or []:
        if not name:
            continue
        lowered = name.lower()
        if any(keyword in lowered for keyword in WAN_NAME_KEYWORDS):
            matches.append(name)
    return matches
