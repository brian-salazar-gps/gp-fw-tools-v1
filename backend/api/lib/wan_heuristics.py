"""
Shared heuristic for auto-detecting WAN/untrusted zones or interfaces by name.

Originally used only by batch assessment runs (no human in the loop to
manually mark untrusted zones/interfaces). Also surfaced in the single-file
UI's /validate response as a suggestion — the review screen pre-selects
these zones/interfaces as untrusted and lets the user flip an "Auto-select
untrusted zones" toggle off, or just click individual zones to adjust,
without that being treated as a replacement for manual review accuracy.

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
    substring match).

    Used as:
      1. The default "untrusted zones" selection for batch-mode assessments,
         where no manual zone review step occurs.
      2. A suggested pre-selection in the single-file UI's review screen,
         surfaced via /validate's "suggested_untrusted" field — applied by
         the frontend only when the user hasn't turned off the "auto-select"
         toggle, and never prevents manually adding/removing zones.
    """
    matches = []
    for name in zone_names or []:
        if not name:
            continue
        lowered = name.lower()
        if any(keyword in lowered for keyword in WAN_NAME_KEYWORDS):
            matches.append(name)
    return matches
