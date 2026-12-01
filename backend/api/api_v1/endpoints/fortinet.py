from fastapi import APIRouter, File, UploadFile, Form
from fastapi.responses import FileResponse, JSONResponse
from fastapi.concurrency import run_in_threadpool
from starlette.background import BackgroundTask
from typing import List
from api.lib.fortinet.FortinetConfig import FortinetConfig
from api.lib.fortinet.FortinetFilteringAssessment import FortinetFilteringAssessment
from api.lib.fortinet.FortinetGlobalAssessment import FortinetGlobalAssessment
from api.lib.fortinet.FortinetAssessmentWorkbook import FortinetAssessmentWorkbook
from api.lib.workbook.AssessmentWorkbook import CFG_OVERVIEW_TEXT, FILTERING_OVERVIEW_TEXT
from api.lib.wan_heuristics import guess_wan_zones
import os, json, uuid, zipfile, tempfile

router = APIRouter()

def remove_file(path: str) -> None:
    if os.path.exists(path):
        os.remove(path)

def remove_dir(path: str) -> None:
    import shutil
    if os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)

def _patch_standalone_rule_attribution(rules: dict, hostname: str):
    """
    Fortinet has no device-group/Panorama concept - every assessment is
    inherently single-firewall. Rule dicts have no 'device_group'/
    'applicable_firewalls' fields at all (unlike Palo, which at least
    tries to read a Panorama 'loc' attribute). Patches both onto every
    rule in place, to this firewall's own hostname, so the combined-style
    Configuration/Filtering/Top-Findings tabs (which read those fields)
    show a real label instead of "(none)" - same fix as Palo's standalone
    path, just unconditional here since there's no other case.
    """
    for rule in rules.values():
        rule['device_group'] = hostname
        rule['applicable_firewalls'] = [hostname]

def _build_inventory_unit(config: FortinetConfig, hostname: str, total_rules: int):
    """
    Shared by /generate-workbook and /generate-workbook-batch's
    _process_one. A FortiGate config backup never carries a serial number
    (only `get system status` on a live device does - see
    FortinetConfig.model's docstring) or a config export date, so both
    are left blank with a cell-comment caveat instead of guessing.
    """
    return {
        'device_name': hostname,
        'model': config.model or '',
        'model_note': None if config.model else (
            "Model could not be determined from this config's "
            "#config-version= header comment - either the header is missing "
            "or didn't match the expected format. Not a report-generation gap."
        ),
        'pan_os': config.os_version or '',
        'pan_os_note': None if config.os_version else (
            "FortiOS version could not be determined from this config's "
            "#config-version= header comment - either the header is missing "
            "or didn't match the expected format. Not a report-generation gap."
        ),
        'serial': '',
        'serial_note': (
            "Serial Number is never present in a FortiGate configuration backup "
            "(config export) - only `get system status` on a live device carries "
            "it. Left blank here, not a report-generation gap."
        ),
        'mgmt_address': config.management_ip if config.management_ip != 'None' else '',
        'mgmt_address_note': None if config.management_ip != 'None' else (
            "No mgmt1/mgmt interface IP was found in this config - either the "
            "device manages via a different interface, or this config backup "
            "doesn't carry one. Not a report-generation gap."
        ),
        # Fortinet has no device-group/Panorama-equivalent concept at all
        # (see AGENTS.md) - 'N/A' here, not blank, since the shared
        # In-Scope Inventory tab now also carries Palo/ASA rows that DO
        # have a real Device Group value; a blank Fortinet row next to
        # populated Palo rows reads as a data-generation gap rather than
        # "this vendor has no such concept".
        'device_group': 'N/A',
        'template': '',
        'gp_agent': 'N/A',
        'config_date': '',
        'config_date_note': (
            "FortiGate configuration backups don't carry a clean, parseable "
            "export-date field (only build-related tokens like #buildno/"
            "#conf_file_ver, which aren't export timestamps). Left blank here, "
            "not a report-generation gap."
        ),
        'ha': 'Yes' if config.ha_enabled else ('No' if config.ha_enabled is False else 'Unknown'),
        'ha_note': None if config.ha_enabled is not None else (
            "This config's `system ha` block was missing entirely, so HA status "
            "couldn't be determined."
        ),
    }

def _run_fortinet_audit(lines, output_stub: str, excluded: list, wan_interfaces=None):
    """
    Runs every Fortinet parsing/audit step with NO workbook/xlsxwriter
    involvement - shared by _build_fortinet_workbook (single-vendor
    endpoints, unchanged behavior) and the mixed-vendor combined batch
    endpoint (api_v1/endpoints/combined.py), which needs these results to
    feed into vendor-prefixed tabs in ONE shared workbook instead of a
    standalone Fortinet .xlsx.

    wan_interfaces: explicit WAN/untrusted interface list from the user's
    /validate -> manual-review step (as /generate-workbook passes). Pass
    None to auto-detect instead (guess_wan_zones) - used by both batch
    endpoints, which have no per-file manual review step.

    Returns (ok, message, result-dict-or-None). result dict keys:
        hostname, config, cfg, fil, inventory_unit, address_dups, wan_note
    """
    config = FortinetConfig(lines)
    if not config.hostname:
        return False, "Invalid configuration, hostname not found.", None
    if not config.firewall_rules:
        return False, "Invalid configuration, firewall rules not found.", None

    auto_detected = wan_interfaces is None
    if auto_detected:
        wan_interfaces = guess_wan_zones(config.interfaces)

    cfg = FortinetGlobalAssessment(lines, excluded_checks=excluded)
    fil = FortinetFilteringAssessment(lines, wan_interfaces=wan_interfaces, excluded_checks=excluded)

    hostname = config.hostname or output_stub
    _patch_standalone_rule_attribution(fil.firewall_rules, hostname)

    inventory_unit = _build_inventory_unit(config, hostname, len(fil.firewall_rules))

    # FortinetGlobalAssessment already computes duplicate address-object
    # values itself (keyed by object type: 'ipmask'/'fqdn' - see
    # CFG_V01_036/CFG_V01_047), unlike Palo's get_address_objects()/
    # find_duplicate_object_values() path. Merge both object types into one
    # {duplicated_value: [object_name, ...]} dict for the combined tab; there's
    # no separate "service object" duplicate check on the Fortinet side, so
    # unlike Palo there's only one combined Duplicate Objects tab here.
    address_dups = {}
    for per_type_dups in cfg.duplicate_objects.values():
        address_dups.update(per_type_dups)

    wan_label = "auto-detected WAN interfaces" if auto_detected else "WAN interfaces"
    wan_note = f" ({wan_label}: {', '.join(wan_interfaces) if wan_interfaces else 'none found'})"

    return True, "OK" + wan_note, {
        'hostname': hostname,
        'config': config,
        'cfg': cfg,
        'fil': fil,
        'inventory_unit': inventory_unit,
        'address_dups': address_dups,
        'wan_note': wan_note,
    }

def _build_fortinet_workbook(lines, output_stub: str, excluded: list, wan_interfaces=None):
    """
    Shared by /generate-workbook and /generate-workbook-batch - Fortinet has
    no Panorama-equivalent multi-device concept, so there's only ever one
    processing path (unlike palo.py's standalone/Panorama split).

    Returns (ok, message, wb-or-None).
    """
    ok, msg, audit = _run_fortinet_audit(lines, output_stub, excluded, wan_interfaces)
    if not ok:
        return False, msg, None

    hostname = audit['hostname']
    cfg = audit['cfg']
    fil = audit['fil']

    wb = FortinetAssessmentWorkbook(output_stub)
    wb.create_vulnerability_ws()

    wb.create_in_scope_inventory_ws([audit['inventory_unit']], total_rules=f"{len(fil.firewall_rules):,}")

    cfg_units = [(hostname, [hostname], cfg.findings)]
    cfg_aggregated = wb.build_aggregated_cfg_findings(cfg_units)
    name_agg_filtering = wb.build_aggregated_rule_findings_by_name(list(fil.firewall_rules.values()))

    top_findings = wb.build_top_findings([
        ('Configuration', wb.configuration_finding_data, cfg_aggregated),
        ('Filtering', wb.filtering_finding_data, name_agg_filtering),
    ], top_n=10)
    wb.create_top_findings_ws(top_findings, ws_name='Top 10 Findings',
                               title=f"{hostname} - Top 10 Findings")

    wb.create_combined_configuration_findings_ws(wb.configuration_finding_data, cfg_units, CFG_OVERVIEW_TEXT)
    wb.create_combined_rule_findings_ws('Filtering', '#92CDDC', 'Filtering Findings', FILTERING_OVERVIEW_TEXT,
                                         wb.filtering_finding_data, name_agg_filtering)

    wb.add_filtering_complete_ruleset_as_reviewed(fil.firewall_rules)

    address_dup_units = [(hostname, audit['address_dups'])]
    wb.create_combined_duplicate_objects_ws('Duplicate Objects', '#92CDDC',
                                             'Duplicate Objects', address_dup_units)

    wb.create_data_caveats_ws()
    wb.save()

    return True, "OK" + audit['wan_note'], wb


@router.get("/finding-data")
async def fortinet_finding_data():
    finding_data = {}
    for file in os.listdir(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'lib', 'fortinet', 'finding_data'))):
        if file.endswith(".json"):
            with open(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'lib', 'fortinet', 'finding_data', file))) as f:
                finding_data[file.split(".")[0]] = json.load(f)
    return JSONResponse(content={**finding_data}, media_type="application/json")

@router.post("/validate")
async def fortinet_validate(file: UploadFile = File(...)):
    if not file.content_type.startswith('text/'):
        return {"validated": False, "msg": f"Invalid file type, expected a text file, received {file.content_type}"}

    data = await file.read()
    lines = data.decode().splitlines()

    # Run the heavy parse in a thread so the event loop stays responsive
    config = await run_in_threadpool(FortinetConfig, lines)

    if not config.hostname:
        return {"validated": False, "msg": "Invalid configuration, hostname not found."}

    if not config.firewall_rules:
        return {"validated": False, "msg": "Invalid configuration, firewall rules not found."}

    return {
        "validated": True,
        "msg": "File validated successfully.",
        "interfaces": config.interfaces,
        "suggested_untrusted": guess_wan_zones(config.interfaces),
    }

@router.post("/generate-workbook")
async def fortinet_generate(file: UploadFile = File(...), untrusted_criteria=Form(...), excluded_checks=Form(...)):
    print(f'started assessment of {file.filename}')

    if not file.content_type.startswith('text/'):
        return {"msg": f"Invalid file type, expected a text file, received {file.content_type}"}

    filename = ''.join(file.filename.split(".")[:-1])
    data = await file.read()
    lines = data.decode().splitlines()
    excluded = json.loads(excluded_checks)
    wan     = json.loads(untrusted_criteria)

    ok, msg, wb = await run_in_threadpool(_build_fortinet_workbook, lines, filename, excluded, wan)
    if not ok or wb is None:
        return {"msg": msg}

    print(f'finished assessment of {file.filename}')

    headers = {'Content-Disposition': f'attachment; filename={filename}'}
    return FileResponse(path=wb.filename, headers=headers, status_code=200, filename=filename,
                        background=BackgroundTask(remove_file, wb.filename))

@router.post("/generate-workbook-batch")
async def fortinet_generate_batch(files: List[UploadFile] = File(...), excluded_checks=Form(...)):
    """
    Batch version of /generate-workbook. See palo.py's generate-workbook-batch
    for full behavior notes (shared pattern across vendors). No per-file
    manual WAN-zone review step here, so each file's WAN interfaces are
    auto-detected (guess_wan_zones), same as palo.py's batch path.
    """
    excluded = json.loads(excluded_checks)

    batch_dir = tempfile.mkdtemp(prefix="fortinet_batch_")
    zip_path = os.path.join(batch_dir, "firewall_assessment_batch.zip")
    summary_lines = []
    succeeded = 0
    failed = 0

    def _process_one(lines, output_stub: str):
        ok, msg, wb = _build_fortinet_workbook(lines, output_stub, excluded)
        if not ok or wb is None:
            return False, msg, None
        return True, msg, wb.filename

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for file in files:
            display_name = file.filename or "unknown"
            try:
                data = await file.read()
                lines = data.decode().splitlines()
            except Exception as e:
                failed += 1
                summary_lines.append(f"[SKIPPED] {display_name}: could not read/decode file ({e})")
                continue

            output_stub = ''.join(display_name.split(".")[:-1]) or display_name
            unique_stub = f"{output_stub}__{uuid.uuid4().hex[:8]}"

            try:
                ok, msg, wb_path = await run_in_threadpool(_process_one, lines, unique_stub)
            except Exception as e:
                ok, msg, wb_path = False, f"Unhandled error during assessment: {e}", None

            if ok and wb_path:
                succeeded += 1
                zf.write(wb_path, arcname=f"{output_stub}.xlsx")
                remove_file(wb_path)
                summary_lines.append(f"[OK] {display_name}: {msg}")
            else:
                failed += 1
                summary_lines.append(f"[SKIPPED] {display_name}: {msg}")

        header = (
            f"Firewall Assessment Batch Summary\n"
            f"Total files: {len(files)} | Succeeded: {succeeded} | Skipped/Failed: {failed}\n"
            + "-" * 60 + "\n"
        )
        zf.writestr("batch_summary.txt", header + "\n".join(summary_lines) + "\n")

    print(f"batch assessment complete: {succeeded} succeeded, {failed} skipped/failed out of {len(files)}")

    headers = {'Content-Disposition': 'attachment; filename=firewall_assessment_batch.zip'}
    return FileResponse(zip_path, headers=headers, status_code=200,
                        filename="firewall_assessment_batch.zip", media_type="application/zip",
                        background=BackgroundTask(remove_dir, batch_dir))
