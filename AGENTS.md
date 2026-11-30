# gp-fw-tools-v1 — persistent project context

Read this before touching anything in this repo. If something important
isn't captured here, add it — don't rely on conversation memory.

## What this is

FastAPI backend + static HTML frontend. Two tools in one app:
- **Config Sanitizer** — strips customer-identifying data from Palo Alto /
  Fortinet / Cisco ASA configs before sharing outside the team.
- **Assessment Tool** — parses a firewall config and generates an Excel
  findings workbook (Palo Alto, Fortinet, Cisco ASA).

Launched standalone via `bash start.sh` (port 8000), or as part of the full
GuidePoint tools suite via the `ninicp` alias — see
`gp-tools-portal/AGENTS.md` for that launcher. When run via `ninicp`, this
backend runs on **port 8001** (Assessment) and **9001** (Sanitizer), not 8000.

## Environment

- Run from source using the pinned venv at
  `/Users/brian.salazar/Documents/Tools/.venvs/gp-tools`, not system Python.
  `/usr/local/bin/python3` is not stable — it silently moved from 3.14 to
  3.15 on 2026-10-26 and broke all backend servers launched via `ninicp`.
  The venv is self-healing: `gp-tools-portal/launch-all.sh` rebuilds it from
  `pinned-requirements.txt` if it's missing or broken.
- No test suite existed before 2026-11-30. `backend/tests/` now has a
  regression suite (pytest). Run with the pinned venv's Python.

## Known gotchas (confirmed against real customer configs — don't re-derive)

- **FortiOS omits `set status enable` from policy exports.** Enabled is the
  implicit default; only an explicit `set status disable` is written for a
  rule an admin turned off. Code must treat a missing `status` field as
  `enable`, not `disable`. This was a real bug (fixed in
  `FortinetFilteringAssessment.py::parse_firewall_rules` via
  `rule.setdefault("status", "enable")`) that caused every enabled rule in
  a 23-rule real customer config to falsely trigger "Disabled Rule Present"
  (`FIL_V01_028`). Regression test:
  `backend/tests/test_fortinet_status_default.py` against the synthetic
  fixture `backend/tests/fixtures/fortinet_status_default.conf` — never
  commit real customer configs as fixtures, only synthetic ones.
- `PaloConfiguration.py` has leftover debug `print()` statements
  ("Hostname was None", "Management address was none.", etc.) that fire on
  every Panorama parse missing those optional fields. Known, not yet
  cleaned up — cosmetic log noise, not a functional bug.
- ASA `.model`/`.serial_number` properties expect the raw config **text**,
  not a file path, passed to `AsaConfig(text)`. Passing a path string
  silently parses nothing useful.
- **Fortinet/ASA workbooks now use the same rich tab structure as Palo**
  (Top 10 Findings / In-Scope Inventory / combined Configuration+Filtering
  finding-block tabs / Filtering Policy ruleset-as-reviewed / combined
  Duplicate Objects / Data Caveats), via `fortinet.py::_build_fortinet_workbook`
  and `asa.py::_build_asa_workbook`. Old per-vendor tab methods
  (`create_summary_worksheet`, `create_fw_review_ws`, `create_cfg_review_ws`,
  `create_duplicate_object_ws`, `create_filtering_ruleset_worksheet`/
  `create_filtering_ruleset_ws`) are left in `FortinetAssessmentWorkbook.py`/
  `AsaAssessmentWorkbook.py` as dead code, not deleted.
- **Neither vendor's config export carries a serial-independent date, and
  Fortinet exports never carry a serial number at all** (only `get system
  status` on a live FortiGate device does). Both are rendered blank in
  In-Scope Inventory with an explanatory cell-comment caveat — this is
  expected, not a bug, for both vendors.
- `FortinetConfig.os_version`/`.ha_enabled` and `AsaConfig.ha_enabled`/
  `.management_ip` are new properties added for the inventory tab:
  - Fortinet `os_version`/`model` come from the `#config-version=` header
    comment (regex on the first two dash-separated fields); `ha_enabled`
    is based on whether `system ha`'s block has a `mode` key at all, NOT
    `override enable/disable` (which only toggles config-sync priority
    within an already-formed HA pair, not whether HA is configured).
  - ASA `ha_enabled` is based on a bare `failover`/`no failover` directive
    line. ASA `management_ip` reads the IP (if any) off the interface
    flagged `management-only` — real customer configs have been seen with
    that interface present but `no ip address` (managed out-of-band), so a
    `None` result there is expected, not a parsing failure.
- Fortinet has no device-group/Panorama-equivalent concept at all, so its
  duplicate-object detection (`FortinetGlobalAssessment.duplicate_objects`,
  keyed `ipmask`/`fqdn`) and ASA's (`GlobalAssessment.duplicate_objects`,
  keyed `network`/`service`) are each merged into a single combined
  "Duplicate Objects" tab — unlike Palo, which has separate Address/Service
  tabs via `AssessmentWorkbook.find_duplicate_object_values()`. Don't try
  to call `find_duplicate_object_values()` for Fortinet/ASA — their object
  dicts don't have the `{'value': ...}` shape it expects; use each
  vendor's own precomputed `duplicate_objects` dict instead.

## Git / commit discipline

- This repo had a week+ of finished-but-uncommitted work sitting in the
  working tree before 2026-11-30 (Palo Panorama device-group splitting,
  new AssessmentWorkbook tabs, WAN auto-detection UI). That is the kind of
  risk to avoid going forward: **commit finished work promptly**, in
  logical pieces, with a clear message. Don't let diffs pile up across
  sessions.
- Never discard uncommitted work without explicit confirmation from Brian,
  even if it looks stale or abandoned — ask first.
- Update `RELEASE_NOTES.md` for any user-facing fix or feature, in the same
  change as the fix.
- Existing convention: Palo Alto's richer workbook tabs
  (Top 10 Findings / Data Caveats / In-Scope Inventory / Duplicate Objects)
  were wired in as an explicit 3-phase project (see commit messages
  `9b97c02`, `b19791a`): Phase 1 single-file, Phase 2 batch/Panorama split.
  Fortinet and ASA got the same tab structure in a later, separately-scoped
  full redesign (2026-11-30) — see the "Fortinet/ASA workbooks now use the
  same rich tab structure" gotcha above for what changed and where.

## Don't touch without cause

Treat already-committed, working vendor logic (Palo/Fortinet/ASA parsers,
workbook builders) as stable. Prefer adding a regression test alongside any
fix rather than refactoring unrelated code while you're in there.
