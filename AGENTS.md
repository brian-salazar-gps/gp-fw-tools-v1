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
- **Palo Alto disabled rules used to be shown as enabled (fixed 2026-12-16).**
  `PaloConfiguration.py::parse_policy_rule` has always parsed PAN-OS's
  `<disabled>yes</disabled>`/absent-means-enabled convention correctly into
  each rule's `disabled` field ('yes'/'no') — the bug was that nothing
  downstream ever read it. Palo had no "Disabled Rule Present" check at all
  (Fortinet has `FIL_V01_028`, ASA has `FIL_V01_015`), and the Filtering
  Policy / Decryption Ruleset As Reviewed sheets had no Status column. Fixed
  by adding `FIL_V01_022` (`PaloAuditSecurityPolicy.py`) and `DEC_V01_013`
  (`PaloAuditDecryptionPolicy.py`), both checking `rule['disabled'] == 'yes'`
  (don't invert this), plus a "Status" column on both sheets in
  `PaloAssessmentWorkbookV2.py` (`FILTERING_RULE_COLUMNS`/
  `DECRYPTION_RULE_COLUMNS` and their `_write_*_rule_row`/
  `add_*_complete_ruleset_as_reviewed`/`add_combined_*_ruleset` methods —
  column count and `merge_range` span grew by one for each sheet type).
  Regression test: `backend/tests/test_palo_disabled_rule.py` against
  synthetic fixture `backend/tests/fixtures/palo_disabled_rule.xml`.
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

## Mixed-vendor combined batch workbook (2026-12-01)

- New endpoint `POST /api/v1/batch/generate-combined-workbook`
  (`api/api_v1/endpoints/combined.py`, registered under `/batch` in
  `api_v1/api.py`) accepts any mix of Palo Alto/Panorama, Fortinet, and
  Cisco ASA files in ONE upload and returns ONE combined `.xlsx` for the
  whole batch. Vendor is auto-detected per file via
  `api/lib/sanitizer.py::detect_vendor`. This is additive — the existing
  per-vendor `/palo`, `/fortinet`, `/asa` `/generate-workbook-batch`
  endpoints are completely untouched and still return a zip per vendor.
- Tab architecture (confirmed design, don't re-derive): "Top 10 Findings",
  "In-Scope Inventory", and "Data Caveats" are the ONLY tabs shared/
  combined across every vendor in a batch. Everything else (Configuration/
  Filtering/Decryption/Filtering Policy/Duplicate Objects) stays separate
  per vendor with a vendor-prefixed sheet name (e.g. "Palo - Filtering",
  "Fortinet - Filtering Policy", "ASA - Dup Address Objects" — note some
  names had to be abbreviated to stay under Excel's 31-char sheet-name
  limit once prefixed, e.g. "Palo - Dup Address Objects").
- `CombinedAssessmentWorkbook` (`api/lib/workbook/CombinedAssessmentWorkbook.py`)
  is the core of this: ONE shared `xlsxwriter.Workbook`, with a
  `vendor_view(workbook_cls)` method that constructs a vendor's own
  workbook class (`PaloAssessmentWorkbookV2`/`FortinetAssessmentWorkbook`/
  `AsaAssessmentWorkbook`) via `__new__` (skipping `__init__`) and points
  its `.wb` at the SAME shared workbook, so each vendor's own unmodified
  tab-writing methods can be called directly against shared tabs with
  vendor-prefixed names — no second parsing/rendering implementation.
  **Never call `.save()` on a `vendor_view()` result** — only the outer
  `CombinedAssessmentWorkbook` should close/save the shared workbook.
- Each vendor's endpoint module (`palo.py`/`fortinet.py`/`asa.py`) exposes
  an audit-only function with zero workbook/xlsxwriter involvement, reused
  by `combined.py` so there's exactly one parsing implementation per
  vendor: `_run_standalone_audit`/`_run_panorama_audit` (Palo — Panorama
  auto-splits into one dict per device-group, reusing
  `PaloPanoramaSplitter`), `_run_fortinet_audit`, `_run_asa_audit`. If you
  add a NEW finding/field to any vendor's workbook, check whether it needs
  to flow through that vendor's audit-only function too, not just its
  `_build_*_workbook`/`_process_*` wrapper.
- **Gotcha:** when the shared `AssessmentWorkbook` base class gets a method
  updated (e.g. the `ws_name` param / optional `vendor` column added to
  `create_in_scope_inventory_ws`, `_write_comment_and_log`,
  `create_data_caveats_ws`, `create_combined_configuration_findings_ws` for
  this feature), check whether `PaloAssessmentWorkbookV2` overrides that
  same method name — it does for all four of those, with a different
  column layout/header text than the base class, so the override does NOT
  automatically inherit the base class change and must be manually brought
  up to date. Fortinet/ASA's workbook classes don't override any of those
  four, so they inherit cleanly. Always grep for `def <method_name>` across
  all workbook classes before assuming a base-class change took effect
  everywhere.
- In-Scope Inventory's "Device Group" column renders "N/A" for any
  vendor/config with no real device-group concept (Fortinet, ASA,
  standalone Palo) rather than leaving it blank — this is intentional, not
  a gap. Fortinet's OWN "Filtering Policy" tab (not the shared inventory
  tab) had its "Device Group" column removed entirely, since Fortinet has
  no such concept at all.
- Software/CVE-EOL tab is intentionally skipped entirely in the combined
  workbook for this first version. Real CVE/EOL lookups for Fortinet and
  Cisco ASA (Palo Alto already has `PanOsVulnerabilityLookup`) are a noted
  future enhancement — not yet scoped or started.
- `assessment.html`'s Batch (Folder) mode (`asmBatchRun()`) calls this new
  endpoint directly with every dropped file regardless of vendor, and
  downloads the one resulting workbook. Vendor grouping/detection for
  routing purposes is now entirely server-side; the old client-side
  prefix-sniff-and-group-by-vendor step was removed as dead code once the
  single combined endpoint made it unnecessary.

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
