"""
Mixed-vendor combined batch endpoint: accepts any mix of Palo Alto /
Panorama, Fortinet, and Cisco ASA config files in one upload and returns
ONE combined .xlsx workbook for the whole batch, instead of a zip of
one-workbook-per-file (what the existing per-vendor /generate-workbook-batch
endpoints return).

Design (per boss's confirmed decisions - see AGENTS.md "Mixed-vendor
combined batch workbook" section):
  - "Top 10 Findings", "In-Scope Inventory", and "Data Caveats" are ONE
    shared tab each, combined across every vendor/file in the batch.
  - Everything else (Configuration/Filtering/Decryption/Filtering Policy/
    Duplicate Objects) stays separate PER VENDOR, with vendor-prefixed
    sheet names (e.g. "Palo - Filtering", "Fortinet - Filtering Policy"),
    reusing each vendor's OWN existing workbook class/tab-writing methods
    completely unmodified via CombinedAssessmentWorkbook.vendor_view().
  - Software/CVE-EOL tab: out of scope for v1 (not included at all) - see
    RELEASE_NOTES.md for the noted future Fortinet/Cisco CVE-EOL idea.
  - Panorama exports ARE supported: auto-split into per-device-group units
    (reusing PaloPanoramaSplitter via palo.py's _run_panorama_audit) and
    folded into the shared tabs + Palo's per-vendor tabs grouped by device
    group, exactly like a standalone Palo batch's fleet-wide tabs.

This endpoint does NOT touch /palo, /fortinet, /asa's own
/generate-workbook-batch endpoints - those stay exactly as they are for
backward compatibility. It reuses their audit-only functions
(_run_standalone_audit / _run_panorama_audit / _run_fortinet_audit /
_run_asa_audit) so there is exactly one parsing implementation per vendor,
not a second copy maintained here.
"""
from fastapi import APIRouter, File, UploadFile, Form
from fastapi.responses import FileResponse
from fastapi.concurrency import run_in_threadpool
from starlette.background import BackgroundTask
from typing import List
import os, json, uuid

from api.lib.sanitizer import detect_vendor
from api.lib.workbook.CombinedAssessmentWorkbook import CombinedAssessmentWorkbook
from api.lib.workbook.AssessmentWorkbook import CFG_OVERVIEW_TEXT, FILTERING_OVERVIEW_TEXT
from api.lib.palo.PaloAssessmentWorkbookV2 import (
    PaloAssessmentWorkbookV2, DECRYPTION_OVERVIEW_TEXT,
)
from api.lib.fortinet.FortinetAssessmentWorkbook import FortinetAssessmentWorkbook
from api.lib.asa.AsaAssessmentWorkbook import AsaAssessmentWorkbook
from api.lib.palo import PaloPanoramaSplitter as pps

from api.api_v1.endpoints.palo import (
    _is_panorama_text, _run_standalone_audit, _run_panorama_audit,
)
from api.api_v1.endpoints.fortinet import _run_fortinet_audit
from api.api_v1.endpoints.asa import _run_asa_audit

router = APIRouter()


def remove_file(path: str) -> None:
    if os.path.exists(path):
        os.remove(path)


def _decode(data: bytes) -> str:
    """
    Same fallback order as sanitizer.py's /sanitize - try UTF-8 first,
    fall back to latin-1 (needed for some real ASA configs with
    non-ASCII characters in banner/remark text).
    """
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _run_one_file_audit(display_name: str, text: str, serial_to_hostname: dict, excluded: list):
    """
    Detects the vendor of ONE uploaded file's text and runs that vendor's
    existing audit-only function. Returns (ok, vendor, message, result),
    where result is:
      - Palo standalone: the _run_standalone_audit result dict
      - Palo Panorama:   a list of _run_panorama_device_group_audit-shaped
                          dicts (from _run_panorama_audit)
      - Fortinet/ASA:    the respective _run_*_audit result dict

    vendor is one of 'palo', 'fortinet', 'asa', or None if detection/
    parsing failed (ok is False in that case).
    """
    vendor = detect_vendor(text)
    output_stub = ''.join(display_name.split(".")[:-1]) or display_name
    unique_stub = f"{output_stub}__{uuid.uuid4().hex[:8]}"

    if vendor == 'palo':
        if _is_panorama_text(text):
            ok, msg, audits = _run_panorama_audit(text, excluded, serial_to_hostname)
            if not ok:
                return False, vendor, msg, None
            return True, vendor, msg, {'kind': 'panorama', 'device_groups': audits}
        ok, msg, audit = _run_standalone_audit(text, unique_stub, excluded)
        if not ok:
            return False, vendor, msg, None
        return True, vendor, msg, {'kind': 'standalone', **audit}

    if vendor == 'fortinet':
        ok, msg, audit = _run_fortinet_audit(text.splitlines(), unique_stub, excluded)
        if not ok:
            return False, vendor, msg, None
        return True, vendor, msg, audit

    if vendor == 'asa':
        ok, msg, audit = _run_asa_audit(text, unique_stub, excluded)
        if not ok:
            return False, vendor, msg, None
        return True, vendor, msg, audit

    return False, None, "Could not detect vendor (not a recognized Palo Alto/Panorama, Fortinet, or Cisco ASA config).", None


def _build_combined_workbook(file_payloads: list, excluded: list, base_stub: str):
    """
    Runs on the threadpool. file_payloads: list of (display_name, text)
    tuples already read/decoded by the caller.

    Returns (ok, message, workbook_path_or_None). ok=False only if EVERY
    file failed (nothing to put in a workbook) - a partial batch (some
    files failed, at least one succeeded) still returns ok=True with a
    message noting the skips, matching every existing batch endpoint's
    convention of not failing the whole batch for one bad file.
    """
    all_filenames = [name for name, _ in file_payloads]
    serial_to_hostname = pps.build_serial_to_hostname_map(all_filenames)

    per_file_results = []  # (display_name, vendor, ok, msg, result)
    for display_name, text in file_payloads:
        try:
            ok, vendor, msg, result = _run_one_file_audit(display_name, text, serial_to_hostname, excluded)
        except Exception as e:
            ok, vendor, msg, result = False, None, f"Unhandled error during assessment: {e}", None
        per_file_results.append((display_name, vendor, ok, msg, result))

    if not any(ok for _, _, ok, _, _ in per_file_results):
        summary = "\n".join(f"[SKIPPED] {name}: {msg}" for name, _, _, msg, _ in per_file_results)
        return False, "No file in this batch could be assessed:\n" + summary, None

    combined = CombinedAssessmentWorkbook(base_stub)

    inventory_units = []
    cfg_units_by_vendor = {'palo': [], 'fortinet': [], 'asa': []}
    filtering_name_agg_by_vendor = {'palo': [], 'fortinet': [], 'asa': []}
    decryption_name_agg = []
    top_finding_sections = []  # (source_label, finding_data, aggregated)
    palo_fil_rules, palo_dec_rules = [], []
    fortinet_rules_by_hostname = []
    asa_rules = []
    palo_address_dup_units, palo_service_dup_units = [], []
    fortinet_dup_units, asa_dup_units = [], []
    palo_cfg_finding_data = palo_fil_finding_data = palo_dec_finding_data = None
    fortinet_cfg_finding_data = fortinet_fil_finding_data = None
    asa_cfg_finding_data = asa_fil_finding_data = None

    total_rule_counts = {'palo_sec': 0, 'palo_dec': 0, 'fortinet': 0, 'asa': 0}

    summary_lines = []
    succeeded = 0
    failed = 0

    for display_name, vendor, ok, msg, result in per_file_results:
        if not ok:
            failed += 1
            summary_lines.append(f"[SKIPPED] {display_name}: {msg}")
            continue
        succeeded += 1
        summary_lines.append(f"[OK] {display_name} ({vendor}): {msg}")

        if vendor == 'palo':
            if result['kind'] == 'standalone':
                hostname = result['hostname']
                fil_audit, cfg_audit, dec_audit = result['fil_audit'], result['cfg_audit'], result['dec_audit']
                unit = dict(result['inventory_unit'])
                unit['vendor'] = 'Palo Alto'
                inventory_units.append(unit)
                cfg_units_by_vendor['palo'].append((hostname, [hostname], cfg_audit.cfg_findings))
                palo_fil_rules.extend(fil_audit.security_rules)
                palo_dec_rules.extend(dec_audit.decryption_rules)
                palo_address_dup_units.append((hostname, result['address_dups']))
                palo_service_dup_units.append((hostname, result['service_dups']))
                total_rule_counts['palo_sec'] += len(fil_audit.security_rules)
                total_rule_counts['palo_dec'] += len(dec_audit.decryption_rules)
                if palo_cfg_finding_data is None:
                    # Loaded lazily below via a throwaway vendor_view - see
                    # after this loop. Placeholder dicts filled in there.
                    pass
            else:  # panorama
                for dg_audit in result['device_groups']:
                    if dg_audit.get('failed'):
                        summary_lines.append(f"    [{display_name} / {dg_audit['dg']}] FAILED: {dg_audit['failed']}")
                        continue
                    dg = dg_audit['dg']
                    fil_audit, cfg_audit, dec_audit = dg_audit['fil_audit'], dg_audit['cfg_audit'], dg_audit['dec_audit']
                    for unit in dg_audit['inventory_units']:
                        u = dict(unit)
                        u['vendor'] = 'Palo Alto'
                        inventory_units.append(u)
                    cfg_units_by_vendor['palo'].append((dg, dg_audit['dg_hostnames'] or [dg], cfg_audit.cfg_findings))
                    palo_fil_rules.extend(fil_audit.security_rules)
                    palo_dec_rules.extend(dec_audit.decryption_rules)
                    palo_address_dup_units.append((dg, dg_audit['address_dups']))
                    palo_service_dup_units.append((dg, dg_audit['service_dups']))
                    total_rule_counts['palo_sec'] += len(dg_audit['sec_rules'])
                    total_rule_counts['palo_dec'] += len(dg_audit['dec_rules'])

        elif vendor == 'fortinet':
            hostname = result['hostname']
            cfg, fil = result['cfg'], result['fil']
            unit = dict(result['inventory_unit'])
            unit['vendor'] = 'Fortinet'
            inventory_units.append(unit)
            cfg_units_by_vendor['fortinet'].append((hostname, [hostname], cfg.findings))
            fortinet_rules_by_hostname.append((hostname, fil.firewall_rules))
            fortinet_dup_units.append((hostname, result['address_dups']))
            total_rule_counts['fortinet'] += len(fil.firewall_rules)
            if fortinet_cfg_finding_data is None:
                fortinet_cfg_finding_data = cfg.finding_data
                fortinet_fil_finding_data = fil.finding_data

        elif vendor == 'asa':
            hostname = result['hostname']
            cfg, fil = result['cfg'], result['fil']
            unit = dict(result['inventory_unit'])
            unit['vendor'] = 'Cisco ASA'
            inventory_units.append(unit)
            cfg_units_by_vendor['asa'].append((hostname, [hostname], cfg.findings))
            asa_rules.extend(fil.parsed_acls)
            asa_dup_units.append((hostname, result['combined_dups']))
            total_rule_counts['asa'] += len(fil.parsed_acls)
            if asa_cfg_finding_data is None:
                asa_cfg_finding_data = cfg.finding_data
                asa_fil_finding_data = fil.finding_data
            # ASA's cfg/fil GlobalAssessment/FilteringAssessment objects
            # own a temp config file each - must be deleted once we're
            # done reading from them (see _run_asa_audit's docstring).
            cfg.delete_temporary_config_file()
            fil.delete_temporary_config_file()

    # --- Shared tabs: In-Scope Inventory, Top 10 Findings, Data Caveats ---
    total_rules_text = (
        f"{total_rule_counts['palo_sec']:,} Palo security + {total_rule_counts['palo_dec']:,} Palo decryption, "
        f"{total_rule_counts['fortinet']:,} Fortinet, {total_rule_counts['asa']:,} ASA"
    )
    combined.create_in_scope_inventory_ws(inventory_units, total_rules=total_rules_text)

    if cfg_units_by_vendor['palo']:
        palo_view = combined.vendor_view(PaloAssessmentWorkbookV2)
        palo_cfg_finding_data = palo_view.configuration_finding_data
        palo_fil_finding_data = palo_view.filtering_finding_data
        palo_dec_finding_data = palo_view.decryption_finding_data

        cfg_aggregated = palo_view.build_aggregated_cfg_findings(cfg_units_by_vendor['palo'])
        name_agg_filtering = palo_view.build_aggregated_rule_findings_by_name(palo_fil_rules)
        name_agg_decryption = palo_view.build_aggregated_rule_findings_by_name(palo_dec_rules)
        top_finding_sections.append(('Palo - Configuration', palo_cfg_finding_data, cfg_aggregated))
        top_finding_sections.append(('Palo - Filtering', palo_fil_finding_data, name_agg_filtering))
        top_finding_sections.append(('Palo - Decryption', palo_dec_finding_data, name_agg_decryption))

        palo_view.create_combined_configuration_findings_ws(
            palo_cfg_finding_data, cfg_units_by_vendor['palo'], CFG_OVERVIEW_TEXT, ws_name='Palo - Configuration')
        palo_view.create_combined_rule_findings_ws(
            'Palo - Filtering', '#92CDDC', 'Filtering Findings', FILTERING_OVERVIEW_TEXT,
            palo_fil_finding_data, name_agg_filtering)
        palo_view.create_combined_rule_findings_ws(
            'Palo - Decryption', '#344DFB', 'Decryption Findings', DECRYPTION_OVERVIEW_TEXT,
            palo_dec_finding_data, name_agg_decryption)
        palo_view.add_combined_filtering_ruleset(palo_fil_rules, ws_name='Palo - Filtering Policy')
        palo_view.add_combined_decryption_ruleset(palo_dec_rules, ws_name='Palo - DEC Ruleset As Reviewed')
        palo_view.create_combined_duplicate_objects_ws(
            'Palo - Dup Address Objects', '#92CDDC', 'Duplicate Address Objects', palo_address_dup_units)
        palo_view.create_combined_duplicate_objects_ws(
            'Palo - Dup Service Objects', '#92CDDC', 'Duplicate Service Objects', palo_service_dup_units)

    if cfg_units_by_vendor['fortinet']:
        fortinet_view = combined.vendor_view(FortinetAssessmentWorkbook)
        cfg_aggregated = fortinet_view.build_aggregated_cfg_findings(cfg_units_by_vendor['fortinet'])
        all_fortinet_rules = [r for _, rules in fortinet_rules_by_hostname for r in rules.values()]
        name_agg_filtering = fortinet_view.build_aggregated_rule_findings_by_name(all_fortinet_rules)
        top_finding_sections.append(('Fortinet - Configuration', fortinet_cfg_finding_data, cfg_aggregated))
        top_finding_sections.append(('Fortinet - Filtering', fortinet_fil_finding_data, name_agg_filtering))

        fortinet_view.create_combined_configuration_findings_ws(
            fortinet_cfg_finding_data, cfg_units_by_vendor['fortinet'], CFG_OVERVIEW_TEXT, ws_name='Fortinet - Configuration')
        fortinet_view.create_combined_rule_findings_ws(
            'Fortinet - Filtering', '#92CDDC', 'Filtering Findings', FILTERING_OVERVIEW_TEXT,
            fortinet_fil_finding_data, name_agg_filtering)
        fortinet_view.add_combined_filtering_ruleset(fortinet_rules_by_hostname, ws_name='Fortinet - Filtering Policy')
        fortinet_view.create_combined_duplicate_objects_ws(
            'Fortinet - Duplicate Objects', '#92CDDC', 'Duplicate Objects', fortinet_dup_units)

    if cfg_units_by_vendor['asa']:
        asa_view = combined.vendor_view(AsaAssessmentWorkbook)
        cfg_aggregated = asa_view.build_aggregated_cfg_findings(cfg_units_by_vendor['asa'])
        name_agg_filtering = asa_view.build_aggregated_rule_findings_by_name(asa_rules)
        top_finding_sections.append(('ASA - Configuration', asa_cfg_finding_data, cfg_aggregated))
        top_finding_sections.append(('ASA - Filtering', asa_fil_finding_data, name_agg_filtering))

        asa_view.create_combined_configuration_findings_ws(
            asa_cfg_finding_data, cfg_units_by_vendor['asa'], CFG_OVERVIEW_TEXT, ws_name='ASA - Configuration')
        asa_view.create_combined_rule_findings_ws(
            'ASA - Filtering', '#92CDDC', 'Filtering Findings', FILTERING_OVERVIEW_TEXT,
            asa_fil_finding_data, name_agg_filtering)
        asa_view.add_combined_filtering_ruleset(asa_rules, ws_name='ASA - Filtering Policy')
        asa_view.create_combined_duplicate_objects_ws(
            'ASA - Duplicate Objects', '#92CDDC', 'Duplicate Objects', asa_dup_units)

    top_findings = combined.build_top_findings(top_finding_sections, top_n=10)
    combined.create_top_findings_ws(top_findings, ws_name='Top 10 Findings',
                                     title="Combined Batch - Top 10 Findings")

    # Must be called last, after every other create_*_ws call above that
    # might register a caveat, so self._caveats is complete.
    combined.create_data_caveats_ws()
    combined.save()

    header = (
        f"Mixed-Vendor Combined Batch Summary\n"
        f"Total files: {len(file_payloads)} | Succeeded: {succeeded} | Skipped/Failed: {failed}\n"
        + "-" * 60 + "\n"
    )
    return True, header + "\n".join(summary_lines), combined.filename


@router.post("/generate-combined-workbook")
async def generate_combined_workbook(files: List[UploadFile] = File(...), excluded_checks=Form(default="[]")):
    """
    Accepts any mix of Palo Alto / Panorama, Fortinet, and Cisco ASA
    config files in one upload. Vendor is auto-detected per file
    (api.lib.sanitizer.detect_vendor) - no vendor selection needed from
    the caller. Returns ONE combined .xlsx (not a zip) covering every
    file in the batch - see this module's docstring for the tab layout.

    Panorama exports are auto-split into per-device-group units, same as
    the per-vendor Palo batch endpoint, and folded into the shared/Palo
    tabs grouped by device group.
    """
    excluded = json.loads(excluded_checks)

    file_payloads = []
    for file in files:
        display_name = file.filename or "unknown"
        try:
            data = await file.read()
            text = _decode(data)
        except Exception as e:
            file_payloads.append((display_name, None))
            continue
        file_payloads.append((display_name, text))

    # Files that failed to even decode never reach _run_one_file_audit -
    # filter them out here with a clear reason, rather than letting a
    # None text value crash vendor detection.
    good_payloads = [(name, text) for name, text in file_payloads if text is not None]
    bad_names = [name for name, text in file_payloads if text is None]

    base_stub = f"combined_batch__{uuid.uuid4().hex[:8]}"

    if not good_payloads:
        return {"msg": "No file in this batch could be read/decoded: " + ", ".join(bad_names)}

    try:
        ok, msg, wb_path = await run_in_threadpool(_build_combined_workbook, good_payloads, excluded, base_stub)
    except Exception as e:
        ok, msg, wb_path = False, f"Unhandled error during assessment: {e}", None

    if not ok or not wb_path:
        return {"msg": msg}

    if bad_names:
        msg += "\n" + "\n".join(f"[SKIPPED] {name}: could not read/decode file" for name in bad_names)

    print(msg)

    filename = "firewall_assessment_combined_batch.xlsx"
    headers = {'Content-Disposition': f'attachment; filename={filename}'}
    return FileResponse(path=wb_path, headers=headers, status_code=200, filename=filename,
                        background=BackgroundTask(remove_file, wb_path))
