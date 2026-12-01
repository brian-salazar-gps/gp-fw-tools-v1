from fastapi import APIRouter, File, UploadFile, Form
from fastapi.responses import FileResponse, JSONResponse
from fastapi.concurrency import run_in_threadpool
from starlette.background import BackgroundTask
from typing import List
from api.lib.asa.AsaConfig import AsaConfig
from api.lib.asa.AsaFilteringAssessment import FilteringAssessment
from api.lib.asa.AsaGlobalAsessment import GlobalAssessment
from api.lib.asa.AsaAssessmentWorkbook import AsaAssessmentWorkbook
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

def _patch_standalone_rule_attribution(rules: list, hostname: str):
    """
    ASA has no device-group/Panorama concept - every assessment is
    inherently single-firewall. Rule dicts (parsed_acls entries) have no
    'device_group'/'applicable_firewalls'/'name' fields at all (ACL
    entries use 'acl_name', not 'name' - see build_aggregated_rule_findings_by_name's
    expected shape). Patches all three onto every rule in place, so the
    combined-style Filtering/Top-Findings tabs (which read those fields)
    show a real label instead of "(none)" - same fix as Palo's/Fortinet's
    standalone path.
    """
    for rule in rules:
        rule['device_group'] = hostname
        rule['applicable_firewalls'] = [hostname]
        rule['name'] = rule.get('acl_name', '')

def _build_inventory_unit(hostname: str, model, version, serial, mgmt_ip, ha):
    """
    Shared by /generate-workbook and /generate-workbook-batch's
    _process_one. An ASA config export never carries a clean, parseable
    export-date field (only the ': Saved'/': Serial Number:'/': Hardware:'
    header comments - confirmed against a real customer config), so
    config_date is always left blank with a cell-comment caveat.
    """
    return {
        'device_name': hostname,
        'model': model or '',
        'model_note': None if model else (
            "Model could not be determined from this config's \": Hardware:\" "
            "header comment - either the header is missing or didn't match "
            "the expected format. Not a report-generation gap."
        ),
        'pan_os': version or '',
        'pan_os_note': None if version else (
            "ASA version could not be determined from this config's "
            "\"ASA Version\" header line - either the header is missing or "
            "didn't match the expected format. Not a report-generation gap."
        ),
        'serial': serial or '',
        'serial_note': None if serial else (
            "Serial Number could not be determined from this config's "
            "\": Serial Number:\" header comment - either the header is "
            "missing or didn't match the expected format. Not a "
            "report-generation gap."
        ),
        'mgmt_address': mgmt_ip or '',
        'mgmt_address_note': None if mgmt_ip else (
            "No management-only interface with a configured IP address was "
            "found in this config - either the device manages via a "
            "different interface/out-of-band network, or this config export "
            "doesn't carry one. Not a report-generation gap."
        ),
        # ASA has no device-group/Panorama-equivalent concept at all - 'N/A'
        # here, not blank, since the shared In-Scope Inventory tab now also
        # carries Palo/Fortinet rows (Palo's may have a real Device Group
        # value); a blank ASA row next to populated Palo rows reads as a
        # data-generation gap rather than "this vendor has no such concept".
        'device_group': 'N/A',
        'template': '',
        'gp_agent': 'N/A',
        'config_date': '',
        'config_date_note': (
            "ASA configuration exports don't carry a clean, parseable "
            "export-date field (only header comments like \": Saved\"/"
            "\": Serial Number:\"/\": Hardware:\", none of which are export "
            "timestamps). Left blank here, not a report-generation gap."
        ),
        'ha': 'Yes' if ha else ('No' if ha is False else 'Unknown'),
        'ha_note': None if ha is not None else (
            "This config had no `failover`/`no failover` directive at all, "
            "so HA status couldn't be determined."
        ),
    }

def _run_asa_audit(text, output_stub: str, excluded: list, wan_interfaces=None):
    """
    Runs every ASA parsing/audit step with NO workbook/xlsxwriter
    involvement - shared by _build_asa_workbook (single-vendor endpoints,
    unchanged behavior) and the mixed-vendor combined batch endpoint
    (api_v1/endpoints/combined.py), which needs these results to feed into
    vendor-prefixed tabs in ONE shared workbook instead of a standalone
    ASA .xlsx.

    wan_interfaces: explicit WAN/untrusted interface list from the user's
    /validate -> manual-review step (as /generate-workbook passes). Pass
    None to auto-detect instead (guess_wan_zones) - used by both batch
    endpoints, which have no per-file manual review step.

    NOTE: the ASA untrusted-interface heuristic is currently inert - no
    existing FIL_V01_* check in AsaFilteringAssessment reads
    self.untrusted_interfaces (same gap noted in the old batch endpoint's
    docstring, preserved here).

    Returns (ok, message, result-dict-or-None). On success, result's
    'cfg'/'fil' GlobalAssessment/FilteringAssessment objects each own a
    temp config file the CALLER must delete
    (cfg.delete_temporary_config_file() / fil.delete_temporary_config_file())
    once done reading them - this function doesn't delete its own, same
    contract _build_asa_workbook already had.
    """
    probe = AsaConfig(text, filename=output_stub)
    try:
        if not probe.hostname and not probe.interfaces:
            return False, "Invalid configuration, interfaces not found.", None
        if not probe.acls:
            return False, "Invalid configuration, firewall rules not found.", None
        interface_names = [i.text[10:] for i in probe.interfaces]
        hostname = probe.hostname or output_stub
        model = probe.model
        version = probe.version
        serial = probe.serial_number
        mgmt_ip = probe.management_ip
        ha = probe.ha_enabled
    finally:
        probe.delete_temporary_config_file()

    auto_detected = wan_interfaces is None
    if auto_detected:
        wan_interfaces = guess_wan_zones(interface_names)

    cfg = GlobalAssessment(text, excluded_checks=excluded)
    fil = FilteringAssessment(text, untrusted_interfaces=wan_interfaces, excluded_checks=excluded)

    _patch_standalone_rule_attribution(fil.parsed_acls, hostname)

    inventory_unit = _build_inventory_unit(hostname, model, version, serial, mgmt_ip, ha)

    # ASA's own duplicate-object checks (CFG_V01_031/032) key their
    # results by type ('network'/'service') rather than one flat
    # {duplicated_value: [names]} dict - unlike Palo's
    # get_address_objects()/find_duplicate_object_values() path. Merge
    # both types into one combined tab, same approach as Fortinet's.
    combined_dups = {}
    for per_type_dups in cfg.duplicate_objects.values():
        combined_dups.update(per_type_dups)

    wan_label = "auto-detected WAN interfaces" if auto_detected else "WAN interfaces"
    wan_note = f" ({wan_label}: {', '.join(wan_interfaces) if wan_interfaces else 'none found'})"

    return True, "OK" + wan_note, {
        'hostname': hostname,
        'cfg': cfg,
        'fil': fil,
        'inventory_unit': inventory_unit,
        'combined_dups': combined_dups,
        'wan_note': wan_note,
    }

def _build_asa_workbook(text, output_stub: str, excluded: list, wan_interfaces=None):
    """
    Shared by /generate-workbook and /generate-workbook-batch - ASA has no
    Panorama-equivalent multi-device concept, so there's only ever one
    processing path (unlike palo.py's standalone/Panorama split).

    Returns (ok, message, wb-or-None). The caller owns deleting the probe
    AsaConfig's/GlobalAssessment's/FilteringAssessment's temp config files
    (AsaConfig.delete_temporary_config_file) - this function doesn't delete
    its own.
    """
    ok, msg, audit = _run_asa_audit(text, output_stub, excluded, wan_interfaces)
    if not ok:
        return False, msg, None

    hostname = audit['hostname']
    cfg = audit['cfg']
    fil = audit['fil']

    try:
        wb = AsaAssessmentWorkbook(output_stub)
        wb.create_vulnerability_ws()

        wb.create_in_scope_inventory_ws([audit['inventory_unit']], total_rules=f"{len(fil.parsed_acls):,}")

        cfg_units = [(hostname, [hostname], cfg.findings)]
        cfg_aggregated = wb.build_aggregated_cfg_findings(cfg_units)
        name_agg_filtering = wb.build_aggregated_rule_findings_by_name(fil.parsed_acls)

        top_findings = wb.build_top_findings([
            ('Configuration', cfg.finding_data, cfg_aggregated),
            ('Filtering', fil.finding_data, name_agg_filtering),
        ], top_n=10)
        wb.create_top_findings_ws(top_findings, ws_name='Top 10 Findings',
                                   title=f"{hostname} - Top 10 Findings")

        wb.create_combined_configuration_findings_ws(cfg.finding_data, cfg_units, CFG_OVERVIEW_TEXT)
        wb.create_combined_rule_findings_ws('Filtering', '#92CDDC', 'Filtering Findings', FILTERING_OVERVIEW_TEXT,
                                             fil.finding_data, name_agg_filtering)

        wb.add_filtering_complete_ruleset_as_reviewed(fil.parsed_acls)

        dup_units = [(hostname, audit['combined_dups'])]
        wb.create_combined_duplicate_objects_ws('Duplicate Objects', '#92CDDC',
                                                 'Duplicate Objects', dup_units)

        wb.create_data_caveats_ws()
        wb.save()

        return True, "OK" + audit['wan_note'], wb
    finally:
        cfg.delete_temporary_config_file()
        fil.delete_temporary_config_file()


@router.get("/finding-data")
async def asa_finding_data():
    finding_data = {}
    for file in os.listdir(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'lib', 'asa', 'finding_data'))):
        if file.endswith(".json"):
            with open(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'lib', 'asa', 'finding_data', file))) as f:
                finding_data[file.split(".")[0]] = json.load(f)
    return JSONResponse(content={**finding_data}, media_type="application/json")

@router.post("/validate")
async def asa_validate(file: UploadFile = File(...)):
    if not file.content_type.startswith('text/'):
        return {"validated": False, "msg": f"Invalid file type, expected a text file, received {file.content_type}"}

    data = await file.read()
    text = data.decode(encoding='latin-1')

    config = await run_in_threadpool(AsaConfig, text)

    if not config.interfaces:
        return JSONResponse(
            content={"validated": False, "msg": "Invalid configuration, interfaces not found."},
            background=BackgroundTask(config.delete_temporary_config_file)
        )

    if not config.acls:
        return JSONResponse(
            content={"validated": False, "msg": "Invalid configuration, firewall rules not found."},
            background=BackgroundTask(config.delete_temporary_config_file)
        )

    return JSONResponse(
        content={"validated": True, "msg": "File validated successfully.",
                 "interfaces": [i.text[10:] for i in config.interfaces],
                 "suggested_untrusted": guess_wan_zones([i.text[10:] for i in config.interfaces])},
        background=BackgroundTask(config.delete_temporary_config_file)
    )

@router.post("/generate-workbook")
async def asa_generate(file: UploadFile = File(...),
                       untrusted_criteria=Form(...), excluded_checks=Form(...)):
    print(f'started assessment of {file.filename}')

    if not file.content_type.startswith('text/'):
        return {"msg": f"Invalid file type, expected a text file, received {file.content_type}"}

    filename = ''.join(file.filename.split(".")[:-1])
    data = await file.read()
    text = data.decode(encoding='latin-1')
    excluded = json.loads(excluded_checks)
    wan      = json.loads(untrusted_criteria)

    ok, msg, wb = await run_in_threadpool(_build_asa_workbook, text, filename, excluded, wan)
    if not ok or wb is None:
        return {"msg": msg}

    print(f'finished assessment of {file.filename}')

    headers = {'Content-Disposition': f'attachment; filename={filename}'}
    return FileResponse(path=wb.filename, headers=headers, status_code=200, filename=filename,
                        background=BackgroundTask(remove_file, wb.filename))

@router.post("/generate-workbook-batch")
async def asa_generate_batch(files: List[UploadFile] = File(...), excluded_checks=Form(...)):
    """
    Batch version of /generate-workbook. See palo.py's generate-workbook-batch
    for full behavior notes (shared pattern across vendors). No per-file
    manual WAN-zone review step here, so each file's WAN interfaces are
    auto-detected (guess_wan_zones), same as palo.py's/fortinet.py's batch
    path.

    Note: the ASA untrusted-interface heuristic is currently inert — no
    existing FIL_V01_* check in AsaFilteringAssessment reads
    self.untrusted_interfaces. It's passed through for forward-compatibility
    only; this does not affect any ASA finding today.
    """
    excluded = json.loads(excluded_checks)

    batch_dir = tempfile.mkdtemp(prefix="asa_batch_")
    zip_path = os.path.join(batch_dir, "firewall_assessment_batch.zip")
    summary_lines = []
    succeeded = 0
    failed = 0

    def _process_one(text: str, output_stub: str):
        ok, msg, wb = _build_asa_workbook(text, output_stub, excluded)
        if not ok or wb is None:
            return False, msg, None
        return True, msg, wb.filename

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for file in files:
            display_name = file.filename or "unknown"
            try:
                data = await file.read()
                text = data.decode(encoding='latin-1')
            except Exception as e:
                failed += 1
                summary_lines.append(f"[SKIPPED] {display_name}: could not read/decode file ({e})")
                continue

            output_stub = ''.join(display_name.split(".")[:-1]) or display_name
            unique_stub = f"{output_stub}__{uuid.uuid4().hex[:8]}"

            try:
                ok, msg, wb_path = await run_in_threadpool(_process_one, text, unique_stub)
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
