from fastapi import APIRouter, File, UploadFile, Form
from fastapi.responses import FileResponse, JSONResponse
from fastapi.concurrency import run_in_threadpool
from starlette.background import BackgroundTask
from typing import List
import xml.etree.ElementTree as ET

from api.lib.palo.PaloConfiguration import PaloConfiguration
from api.lib.palo.PaloAuditSecurityPolicy import PaloAuditSecurityPolicy
from api.lib.palo.PaloAuditConfiguration import PaloAuditConfiguration
from api.lib.palo.PaloAuditDecryptionPolicy import PaloAuditDecryptionPolicy
from api.lib.palo.PaloAssessmentWorkbookV2 import PaloAssessmentWorkbookV2
from api.lib.wan_heuristics import guess_wan_zones
from api.lib.palo import PaloPanoramaSplitter as pps

import os, json, uuid, zipfile, tempfile

def remove_file(path: str) -> None:
    if os.path.exists(path):
        os.remove(path)

def remove_dir(path: str) -> None:
    import shutil
    if os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)

router = APIRouter()

@router.get("/finding-data")
async def palo_finding_data():
    finding_data = {}
    for file in os.listdir(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'lib', 'palo', 'finding_data'))):
        if file.endswith(".json"):
            with open(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'lib', 'palo', 'finding_data', file))) as f:
                finding_data[file.split(".")[0]] = json.load(f)
    return JSONResponse(content={**finding_data}, media_type="application/json")

@router.post("/validate")
async def palo_validate(file: UploadFile = File(...)):
    if file.content_type != 'text/xml':
        return {"validated": False, "msg": f"Invalid file type, expected text/xml, received {file.content_type}"}

    data = await file.read()
    text = data.decode()

    config = await run_in_threadpool(PaloConfiguration, text)

    if not config.hostname:
        return {"validated": False, "msg": "Invalid configuration, hostname not found."}

    if not config.security_rules and not config.is_panorama:
        return {"validated": False, "msg": "Invalid configuration, firewall rules not found."}

    return {
        "validated":    True,
        "msg":          "File validated successfully.",
        "zones":        config.zones,
        "is_panorama":  config.is_panorama,
        "device_groups": config.panorama_device_groups if config.is_panorama else [],
        "templates":    config.panorama_templates if config.is_panorama else [],
    }

@router.post("/generate-workbook")
async def palo_generate(file: UploadFile = File(...), untrusted_criteria=Form(...), excluded_checks=Form(...)):
    print(f'started assessment of {file.filename}')

    if file.content_type != 'text/xml':
        return {"msg": f"Invalid file type, expected text/xml, received {file.content_type}"}

    filename = ''.join(file.filename.split(".")[:-1])
    data = await file.read()
    text = data.decode()
    excluded = json.loads(excluded_checks)
    wan      = json.loads(untrusted_criteria)

    def _run_assessment():
        fil_audit = PaloAuditSecurityPolicy(text, wan_zones=wan, excluded_checks=excluded)
        cfg_audit = PaloAuditConfiguration(text, excluded_checks=excluded)
        dec_audit = PaloAuditDecryptionPolicy(text, excluded_checks=excluded)

        wb = PaloAssessmentWorkbookV2(filename)
        wb.create_vulnerability_ws()
        wb.create_summary_worksheet("Configuration Findings Summary", "Configuration", cfg_audit.finding_data, cfg_audit.cfg_findings)
        wb.create_summary_worksheet("Filtering Findings Summary", "Filtering", fil_audit.finding_data, fil_audit.security_policy_findings)
        wb.create_summary_worksheet("Decryption Findings Summary", "Decryption", dec_audit.finding_data, dec_audit.decryption_policy_findings)
        wb.add_filtering_complete_ruleset_as_reviewed(fil_audit.security_rules)
        wb.add_decryption_complete_ruleset_as_reviewed(dec_audit.decryption_rules)
        wb.create_fw_review_ws("Firewall Policy Items For Review", "Filtering Review Items", fil_audit)
        wb.create_cfg_review_ws("Configuration Items For Review", "Configuration Review Items", cfg_audit)
        wb.save()
        return wb

    wb = await run_in_threadpool(_run_assessment)

    print(f'finished assessment of {file.filename}')

    headers = {'Content-Disposition': f'attachment; filename={filename}'}
    return FileResponse(wb.filename, headers=headers, status_code=200, filename=filename,
                        background=BackgroundTask(remove_file, wb.filename))

@router.post("/generate-workbook-batch")
async def palo_generate_batch(files: List[UploadFile] = File(...), excluded_checks=Form(...)):
    """
    Batch version of /generate-workbook. Accepts multiple Palo Alto / Panorama
    XML configs in one request, runs the full assessment on each, and returns
    a single zip.

    Two distinct paths, chosen per-file:

    1. Standalone firewall config -> same as /generate-workbook, one .xlsx.

    2. Panorama config (device-groups/templates present) -> split into ONE
       WORKBOOK PER DEVICE-GROUP rather than one workbook for the whole
       Panorama file. Without this split, every device-group's security/
       decryption rules get flattened into a single undifferentiated list
       with no way to tell which firewall/device-group a given rule belongs
       to (confirmed against a real customer export: 18 device-groups' worth
       of rules had been merged into one workbook with zero attribution).

       - Security/decryption rules: each device-group's own pre+post rules,
         unioned with <shared> pre+post rules (which apply to every
         device-group). See PaloPanoramaSplitter.get_device_group_rules.
       - Configuration-level checks (telnet/NTP/password policy/etc.): each
         device-group is matched to its corresponding template-stack (by
         name, falling back to serial overlap), and checks run against a
         LayeredConfigView that queries every template in the stack in
         priority order — .find() takes the first template with a value,
         .findall() unions results across templates. This mirrors PAN-OS's
         own "higher-priority template wins, list-like settings accumulate"
         behavior without physically merging XML trees (which turned out to
         be unsafe — see PaloPanoramaSplitter module docstring).
       - If 2+ templates in a stack set the SAME known field to DIFFERENT
         values, that's a genuine, narrow conflict (see
         PaloPanoramaSplitter.find_known_field_conflicts) and is surfaced in
         the batch summary as "needs manual review" rather than silently
         picked.
       - Output workbooks are named after the device-group, using the
         per-firewall filenames of sibling files in this same batch (if any
         were dropped alongside the Panorama file) to resolve member
         serials to human-readable hostnames.

    Unlike the single-file flow, there is no per-file zone review step. WAN
    zones for the URL-filtering check (FIL_V01_011) are inferred per-firewall
    via a name-keyword heuristic (see api.lib.wan_heuristics).

    Files that fail to parse/validate are skipped (not fatal to the batch);
    the reason is recorded in batch_summary.txt inside the returned zip.
    """
    excluded = json.loads(excluded_checks)

    batch_dir = tempfile.mkdtemp(prefix="palo_batch_")
    zip_path = os.path.join(batch_dir, "firewall_assessment_batch.zip")
    summary_lines = []
    succeeded = 0
    failed = 0

    # Used to label Panorama device-group workbooks with a human-readable
    # hostname (e.g. "us-fl-lakeland-fw01") instead of a raw serial, IF any
    # sibling per-firewall files were included in this same batch drop.
    all_filenames = [f.filename or "" for f in files]
    serial_to_hostname = pps.build_serial_to_hostname_map(all_filenames)

    def _process_standalone(text: str, output_stub: str):
        """Runs on the threadpool. Returns (ok, message, [workbook_paths])."""
        config = PaloConfiguration(text)
        if not config.hostname:
            return False, "Invalid configuration, hostname not found.", []
        if not config.security_rules:
            return False, "Invalid configuration, firewall rules not found.", []

        wan_zones = guess_wan_zones(config.zones)

        fil_audit = PaloAuditSecurityPolicy(text, wan_zones=wan_zones, excluded_checks=excluded)
        cfg_audit = PaloAuditConfiguration(text, excluded_checks=excluded)
        dec_audit = PaloAuditDecryptionPolicy(text, excluded_checks=excluded)

        wb = PaloAssessmentWorkbookV2(output_stub)
        wb.create_vulnerability_ws()
        wb.create_summary_worksheet("Configuration Findings Summary", "Configuration", cfg_audit.finding_data, cfg_audit.cfg_findings)
        wb.create_summary_worksheet("Filtering Findings Summary", "Filtering", fil_audit.finding_data, fil_audit.security_policy_findings)
        wb.create_summary_worksheet("Decryption Findings Summary", "Decryption", dec_audit.finding_data, dec_audit.decryption_policy_findings)
        wb.add_filtering_complete_ruleset_as_reviewed(fil_audit.security_rules)
        wb.add_decryption_complete_ruleset_as_reviewed(dec_audit.decryption_rules)
        wb.create_fw_review_ws("Firewall Policy Items For Review", "Filtering Review Items", fil_audit)
        wb.create_cfg_review_ws("Configuration Items For Review", "Configuration Review Items", cfg_audit)
        wb.save()

        check_errors = (fil_audit.check_errors or []) + (cfg_audit.check_errors or []) + (dec_audit.check_errors or [])
        wan_note = f" (auto-detected WAN zones: {', '.join(wan_zones) if wan_zones else 'none found'})"
        if check_errors:
            wan_note += f" — {len(check_errors)} individual check(s) skipped due to unexpected config structure: " + \
                "; ".join(check_errors[:5]) + (" ..." if len(check_errors) > 5 else "")
        return True, "OK" + wan_note, [(output_stub, wb.filename)]

    def _process_panorama(text: str, base_stub: str):
        """
        Runs on the threadpool. Returns (ok, message, [(label, workbook_path), ...])
        — one entry per device-group successfully processed.
        """
        root = ET.fromstring(text)
        device_groups = pps.get_device_groups(root)
        if not device_groups:
            return False, "Panorama config detected, but no device-groups found.", []

        stacks = pps.get_template_stacks(root)
        dummy_cfg_for_parser = PaloConfiguration(ET.Element('config', {'version': 'n/a'}))

        results = []
        dg_messages = []

        for dg in device_groups:
            dg_serials = pps.get_device_group_member_serials(root, dg)
            # Resolve "Applicable Firewalls" to every firewall in this
            # device-group's subtree (its own members plus every descendant
            # device-group's members, since a rule set at this tier is
            # inherited by every descendant device-group's firewalls too -
            # not just this device-group's own direct members, which are
            # often empty for organizational/parent device-groups).
            dg_subtree_serials = pps.get_device_group_subtree_serials(root, dg)
            dg_subtree_hostnames = [serial_to_hostname.get(s, s) for s in dg_subtree_serials]

            # Skip device-groups with no rules AND no member devices — these
            # are typically folder/organizational groups (e.g. "predefined",
            # "cloud-firewalls") with nothing to assess, not real omissions.
            sec_rules = pps.get_device_group_rules(root, dg, 'security', dummy_cfg_for_parser.parse_policy_rule, dg_subtree_hostnames)
            dec_rules = pps.get_device_group_rules(root, dg, 'decryption', dummy_cfg_for_parser.parse_policy_rule, dg_subtree_hostnames)
            if not sec_rules and not dec_rules and not dg_serials:
                continue

            stack_name = pps.match_stack_for_device_group(dg, stacks, dg_serials)
            template_names = stacks[stack_name]["templates"] if stack_name else []
            template_configs = pps.get_stack_template_configs(root, template_names) if template_names else []

            conflicts = pps.find_known_field_conflicts(template_configs, template_names[:len(template_configs)]) if template_configs else []

            zones = []
            if template_configs:
                view = pps.LayeredConfigView(template_configs)
                zones = [z.attrib['name'] for z in view.findall(".//vsys/entry/zone/entry")]
            wan_zones = guess_wan_zones(zones)

            try:
                fil_audit = PaloAuditSecurityPolicy(
                    ET.Element('config', {'version': 'n/a'}), wan_zones=wan_zones,
                    excluded_checks=excluded, security_rules_override=sec_rules
                )
                dec_audit = PaloAuditDecryptionPolicy(
                    ET.Element('config', {'version': 'n/a'}),
                    excluded_checks=excluded, decryption_rules_override=dec_rules
                )

                cfg_source = pps.LayeredConfigView(template_configs) if template_configs else ET.Element('config', {'version': 'n/a'})
                cfg_audit = PaloAuditConfiguration(cfg_source, excluded_checks=excluded)

                wb = PaloAssessmentWorkbookV2(f"{base_stub}__{dg}__{uuid.uuid4().hex[:6]}")
                wb.create_vulnerability_ws()
                wb.create_summary_worksheet("Configuration Findings Summary", "Configuration", cfg_audit.finding_data, cfg_audit.cfg_findings)
                wb.create_summary_worksheet("Filtering Findings Summary", "Filtering", fil_audit.finding_data, fil_audit.security_policy_findings)
                wb.create_summary_worksheet("Decryption Findings Summary", "Decryption", dec_audit.finding_data, dec_audit.decryption_policy_findings)
                wb.add_filtering_complete_ruleset_as_reviewed(fil_audit.security_rules)
                wb.add_decryption_complete_ruleset_as_reviewed(dec_audit.decryption_rules)
                wb.create_fw_review_ws("Firewall Policy Items For Review", "Filtering Review Items", fil_audit)
                wb.create_cfg_review_ws("Configuration Items For Review", "Configuration Review Items", cfg_audit)
                wb.save()

                results.append((dg, wb.filename))

                note_parts = [f"{len(sec_rules)} security rule(s), {len(dec_rules)} decryption rule(s)"]
                if dg_serials:
                    hostnames = [serial_to_hostname.get(s, s) for s in dg_serials]
                    note_parts.append(f"member firewall(s): {', '.join(hostnames)}")
                if stack_name:
                    note_parts.append(f"config checks from template-stack '{stack_name}' ({len(template_configs)}/{len(template_names)} templates resolved)")
                else:
                    note_parts.append("no matching template-stack found — configuration-level checks skipped for this device-group")
                if wan_zones:
                    note_parts.append(f"auto-detected WAN zones: {', '.join(wan_zones)}")
                check_errors = (fil_audit.check_errors or []) + (dec_audit.check_errors or []) + (cfg_audit.check_errors or [])
                if check_errors:
                    note_parts.append(f"{len(check_errors)} check(s) skipped due to unexpected config structure")
                if conflicts:
                    note_parts.append(
                        f"MANUAL REVIEW NEEDED — {len(conflicts)} config field(s) disagree across templates in this stack: "
                        + "; ".join(conflicts[:3]) + (" ..." if len(conflicts) > 3 else "")
                    )
                dg_messages.append(f"    [{dg}] " + " | ".join(note_parts))
            except Exception as e:
                dg_messages.append(f"    [{dg}] FAILED: {e}")

        if not results:
            return False, "Panorama config detected, but no device-group produced a workbook (all empty or failed).", []

        summary = f"Panorama config split into {len(results)} device-group workbook(s):\n" + "\n".join(dg_messages)
        return True, summary, results

    def _process_one(filename: str, text: str, output_stub: str):
        if not text.lstrip().startswith('<') and '<config' not in text[:2000]:
            return False, "Not a valid Palo Alto/Panorama XML config (failed content check).", []

        root = ET.fromstring(text)
        is_panorama = (
            root.find('devices/entry/template/entry') is not None or
            root.find('devices/entry/device-group/entry') is not None
        )
        if is_panorama:
            return _process_panorama(text, output_stub)
        return _process_standalone(text, output_stub)

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for file in files:
            display_name = file.filename or "unknown"
            try:
                data = await file.read()
                text = data.decode()
            except Exception as e:
                failed += 1
                summary_lines.append(f"[SKIPPED] {display_name}: could not read/decode file ({e})")
                continue

            output_stub = ''.join(display_name.split(".")[:-1]) or display_name
            unique_stub = f"{output_stub}__{uuid.uuid4().hex[:8]}"

            try:
                ok, msg, wb_entries = await run_in_threadpool(_process_one, display_name, text, unique_stub)
            except Exception as e:
                ok, msg, wb_entries = False, f"Unhandled error during assessment: {e}", []

            if ok and wb_entries:
                succeeded += 1
                for label, wb_path in wb_entries:
                    safe_label = "".join(c if c.isalnum() or c in "-_." else "_" for c in str(label))
                    zf.write(wb_path, arcname=f"{safe_label}.xlsx")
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
