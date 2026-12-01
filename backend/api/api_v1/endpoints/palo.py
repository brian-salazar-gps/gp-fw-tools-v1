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
from api.lib.palo.PaloAssessmentWorkbookV2 import (
    PaloAssessmentWorkbookV2, CFG_OVERVIEW_TEXT, FILTERING_OVERVIEW_TEXT, DECRYPTION_OVERVIEW_TEXT,
)
from api.lib.palo import PanOsVulnerabilityLookup as pvl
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

def _patch_standalone_rule_attribution(rules, hostname):
    """
    Standalone (non-Panorama) configs' rules have no 'loc' attribute, so
    PaloConfiguration.parse_policy_rule leaves 'device_group'/
    'applicable_firewalls' blank - which renders as "(none)" in the new
    combined-style Configuration/Filtering/Decryption/Top-Findings tabs
    (build_aggregated_rule_findings_by_name etc.), a label that's
    confusing for a single-firewall assessment. Patches both fields to
    this firewall's own hostname instead, in place, so those tabs show a
    real, meaningful label.
    """
    for rule in rules:
        if not rule.get('device_group'):
            rule['device_group'] = hostname
        if not rule.get('applicable_firewalls'):
            rule['applicable_firewalls'] = [hostname]

def _software_profile_or_none(version_str):
    """
    Always attempts a live CVE/EOL lookup for the given exact PAN-OS
    version string; returns None (never raises) on ANY failure so a
    network/parse problem falls back to create_vulnerability_ws's
    placeholder row instead of failing the whole assessment.
    """
    if not version_str:
        return None
    try:
        return pvl.get_software_profile(version_str)
    except Exception as e:
        print(f"Software/CVE lookup failed for version {version_str!r}: {e}")
        return None

def _is_panorama_text(text: str) -> bool:
    """
    Cheap standalone-vs-Panorama check against raw XML text, mirroring
    PaloConfiguration.is_panorama. Used by both /generate-workbook and
    /generate-workbook-batch to decide which processing path a given file
    needs, BEFORE constructing any audit objects (which assume one path
    or the other).
    """
    root = ET.fromstring(text)
    return (
        root.find('devices/entry/template/entry') is not None or
        root.find('devices/entry/device-group/entry') is not None
    )

def _run_standalone_audit(text: str, output_stub: str, excluded: list):
    """
    Runs every standalone (non-Panorama) Palo parsing/audit step with NO
    workbook/xlsxwriter involvement - shared by _process_standalone
    (existing /generate-workbook and /generate-workbook-batch endpoints,
    unchanged behavior) and the mixed-vendor combined batch endpoint
    (api_v1/endpoints/combined.py), which needs these results to feed into
    vendor-prefixed tabs in ONE shared workbook instead of a standalone
    Palo .xlsx.

    WAN/untrusted zones are auto-detected (guess_wan_zones) since both
    batch paths have no per-file manual zone-review step.

    Returns (ok, message, result-dict-or-None). result dict keys:
        hostname, fil_audit, cfg_audit, dec_audit, inventory_unit, profile,
        software_candidates, address_dups, service_dups, wan_note
    """
    config = PaloConfiguration(text)
    if not config.hostname:
        return False, "Invalid configuration, hostname not found.", None
    if not config.security_rules:
        return False, "Invalid configuration, firewall rules not found.", None

    wan_zones = guess_wan_zones(config.zones)

    fil_audit = PaloAuditSecurityPolicy(text, wan_zones=wan_zones, excluded_checks=excluded)
    cfg_audit = PaloAuditConfiguration(text, excluded_checks=excluded)
    dec_audit = PaloAuditDecryptionPolicy(text, excluded_checks=excluded)

    hostname = fil_audit.hostname or output_stub
    _patch_standalone_rule_attribution(fil_audit.security_rules, hostname)
    _patch_standalone_rule_attribution(dec_audit.decryption_rules, hostname)

    profile = _software_profile_or_none(fil_audit.version)

    inventory_unit = {
        'device_name': hostname,
        'model': '',
        'model_note': (
            "Model is not present in a standard Palo Alto firewall configuration export "
            "(running-config.xml/device-state export) - only a Panorama or MSP device-"
            "inventory export carries it. Left blank here, not a report-generation gap."
        ),
        'pan_os': fil_audit.version or '',
        'serial': '',
        'serial_note': (
            "Serial Number is not present in a standard Palo Alto firewall configuration "
            "export - only a Panorama or MSP device-inventory export carries it. Left "
            "blank here, not a report-generation gap."
        ),
        'mgmt_address': fil_audit.management_address or '',
        # Standalone (non-Panorama) Palo configs have no device-group
        # concept either - 'N/A' here for the same reason as Fortinet's/
        # ASA's inventory units (see their endpoints' comments): a blank
        # cell next to a real Panorama device-group value elsewhere in a
        # mixed batch reads as a data-generation gap, not "doesn't apply".
        'device_group': 'N/A',
        'template': '',
        'gp_agent': 'N/A',
        'config_date': '',
        'ha': 'Yes' if fil_audit.ha_enabled else ('No' if fil_audit.ha_enabled is False else 'Unknown'),
    }

    software_candidates = []
    if profile is not None and fil_audit.version:
        software_candidates = pvl.build_software_top_finding_candidates({fil_audit.version: [hostname]})

    address_dups = PaloAssessmentWorkbookV2.find_duplicate_object_values(fil_audit.get_address_objects())
    service_dups = PaloAssessmentWorkbookV2.find_duplicate_object_values(fil_audit.get_service_objects())

    check_errors = (fil_audit.check_errors or []) + (cfg_audit.check_errors or []) + (dec_audit.check_errors or [])
    wan_note = f" (auto-detected WAN zones: {', '.join(wan_zones) if wan_zones else 'none found'})"
    if check_errors:
        wan_note += f" — {len(check_errors)} individual check(s) skipped due to unexpected config structure: " + \
            "; ".join(check_errors[:5]) + (" ..." if len(check_errors) > 5 else "")

    return True, "OK" + wan_note, {
        'hostname': hostname,
        'fil_audit': fil_audit,
        'cfg_audit': cfg_audit,
        'dec_audit': dec_audit,
        'inventory_unit': inventory_unit,
        'profile': profile,
        'software_candidates': software_candidates,
        'address_dups': address_dups,
        'service_dups': service_dups,
        'wan_note': wan_note,
    }

def _process_standalone(text: str, output_stub: str, excluded: list):
    """
    Runs on the threadpool. Returns (ok, message, [(label, workbook_path)]).

    Used by the batch endpoint for a standalone (non-Panorama) firewall
    config. WAN/untrusted zones are auto-detected (guess_wan_zones) since
    batch mode has no per-file manual zone-review step — see
    /generate-workbook-batch's docstring.
    """
    ok, msg, audit = _run_standalone_audit(text, output_stub, excluded)
    if not ok:
        return False, msg, []

    hostname = audit['hostname']
    fil_audit = audit['fil_audit']
    cfg_audit = audit['cfg_audit']
    dec_audit = audit['dec_audit']
    profile = audit['profile']

    wb = PaloAssessmentWorkbookV2(output_stub)

    if profile is not None:
        wb.create_vulnerability_ws(
            vulnerability_findings=profile['findings'],
            installed_version=profile['installed'],
            recommended_version=profile['recommended'],
            eol_info=profile['eol'],
        )
    else:
        wb.create_vulnerability_ws()

    total_rules_text = f"{len(fil_audit.security_rules):,} security + {len(dec_audit.decryption_rules):,} decryption"
    wb.create_in_scope_inventory_ws([audit['inventory_unit']], total_rules=total_rules_text)

    cfg_units = [(hostname, [hostname], cfg_audit.cfg_findings)]
    cfg_aggregated = wb.build_aggregated_cfg_findings(cfg_units)
    name_agg_filtering = wb.build_aggregated_rule_findings_by_name(fil_audit.security_rules)
    name_agg_decryption = wb.build_aggregated_rule_findings_by_name(dec_audit.decryption_rules)

    top_findings = wb.build_top_findings([
        ('Configuration', wb.configuration_finding_data, cfg_aggregated),
        ('Filtering', wb.filtering_finding_data, name_agg_filtering),
        ('Decryption', wb.decryption_finding_data, name_agg_decryption),
    ], top_n=10, extra_candidates=audit['software_candidates'])
    wb.create_top_findings_ws(top_findings, ws_name='Top 10 Findings',
                               title=f"{hostname} - Top 10 Findings")

    wb.create_combined_configuration_findings_ws(wb.configuration_finding_data, cfg_units, CFG_OVERVIEW_TEXT)
    wb.create_combined_rule_findings_ws('Filtering', '#92CDDC', 'Filtering Findings', FILTERING_OVERVIEW_TEXT,
                                         wb.filtering_finding_data, name_agg_filtering)
    wb.create_combined_rule_findings_ws('Decryption', '#344DFB', 'Decryption Findings', DECRYPTION_OVERVIEW_TEXT,
                                         wb.decryption_finding_data, name_agg_decryption)

    wb.add_filtering_complete_ruleset_as_reviewed(fil_audit.security_rules)
    wb.add_decryption_complete_ruleset_as_reviewed(dec_audit.decryption_rules)

    address_dup_units = [(hostname, audit['address_dups'])]
    service_dup_units = [(hostname, audit['service_dups'])]
    wb.create_combined_duplicate_objects_ws('Duplicate Address Objects', '#92CDDC',
                                             'Duplicate Address Objects', address_dup_units)
    wb.create_combined_duplicate_objects_ws('Duplicate Service Objects', '#92CDDC',
                                             'Duplicate Service Objects', service_dup_units)

    wb.create_data_caveats_ws()
    wb.save()

    return True, "OK" + audit['wan_note'], [(output_stub, wb.filename)]

def _run_panorama_device_group_audit(dg: str, root, root_cfg, dummy_cfg_for_parser, stacks, excluded: list, serial_to_hostname: dict):
    """
    Runs every parsing/audit step for ONE Panorama device-group, with NO
    workbook/xlsxwriter involvement - shared by _process_panorama
    (existing /generate-workbook and /generate-workbook-batch endpoints,
    unchanged behavior) and the mixed-vendor combined batch endpoint
    (api_v1/endpoints/combined.py).

    Returns None if this device-group should be skipped (no rules AND no
    member devices - an organizational/folder device-group with nothing
    to assess, not a real omission), otherwise a result dict. Raises on
    unexpected parsing errors - callers catch and report a per-device-
    group FAILED status instead of failing the whole batch (see
    _process_panorama).
    """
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
        return None

    stack_name = pps.match_stack_for_device_group(dg, stacks, dg_serials)
    template_names = stacks[stack_name]["templates"] if stack_name else []
    template_configs = pps.get_stack_template_configs(root, template_names) if template_names else []

    conflicts = pps.find_known_field_conflicts(template_configs, template_names[:len(template_configs)]) if template_configs else []

    zones = []
    if template_configs:
        view = pps.LayeredConfigView(template_configs)
        zones = [z.attrib['name'] for z in view.findall(".//vsys/entry/zone/entry")]
    wan_zones = guess_wan_zones(zones)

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

    # Rule-level device_group/applicable_firewalls are already
    # set directly by PaloPanoramaSplitter.get_device_group_rules
    # (dg_subtree_hostnames) - no patching needed here, unlike
    # the standalone path.

    dg_hostnames = [serial_to_hostname.get(s, s) for s in dg_serials] or dg_subtree_hostnames
    pan_os_note = (
        "PAN-OS version is not present in a raw Panorama configuration export for an "
        "individual device-group's member firewalls - only a per-firewall device-state "
        "export or Panorama/MSP device-inventory export carries it. Left blank here, "
        "not a report-generation gap."
    )
    model_note = (
        "Model is not present in a raw Panorama configuration export - only a "
        "Panorama/MSP device-inventory export carries it. Left blank here, not a "
        "report-generation gap."
    )
    mgmt_note = (
        "MGMT Address is not present in a raw Panorama configuration export for an "
        "individual device-group's member firewalls - only a per-firewall device-state "
        "export carries it. Left blank here, not a report-generation gap."
    )
    inventory_units = []
    if dg_hostnames:
        for hn in dg_hostnames:
            serial = next((s for s, h in serial_to_hostname.items() if h == hn), '')
            inventory_units.append({
                'device_name': hn,
                'model': '',
                'model_note': model_note,
                'pan_os': '',
                'pan_os_note': pan_os_note,
                # serial IS known here (resolved from dg_serials via
                # serial_to_hostname) - no caveat note needed unless
                # it couldn't be resolved either.
                'serial': serial,
                'serial_note': None if serial else (
                    "Serial Number could not be resolved for this device-group's member "
                    "- no matching entry was found in this batch's serial-to-hostname map."
                ),
                'mgmt_address': '',
                'mgmt_address_note': mgmt_note,
                'device_group': dg,
                'template': stack_name or '',
                'gp_agent': 'N/A',
                'config_date': '',
                'ha': 'Unknown',
            })
    else:
        # Organizational device-group with rules but no direct
        # members of its own (inherited by descendant
        # device-groups) - still worth one row so the device-
        # group itself isn't silently missing from the inventory.
        inventory_units.append({
            'device_name': dg,
            'model': '', 'model_note': model_note,
            'pan_os': '', 'pan_os_note': pan_os_note,
            'serial': '', 'mgmt_address': '', 'mgmt_address_note': mgmt_note,
            'device_group': dg, 'template': stack_name or '',
            'gp_agent': 'N/A', 'config_date': '', 'ha': 'Unknown',
        })

    # Duplicate Address/Service Objects: scoped to this device-
    # group's own object set (matching the sample's per-unit
    # layout - device-group scope here, not fleet-wide).
    dg_addr = root_cfg.get_device_group_address_objects(dg)
    dg_svc = root_cfg.get_device_group_service_objects(dg)
    address_dups = PaloAssessmentWorkbookV2.find_duplicate_object_values(dg_addr)
    service_dups = PaloAssessmentWorkbookV2.find_duplicate_object_values(dg_svc)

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
    note = f"    [{dg}] " + " | ".join(note_parts)

    return {
        'dg': dg,
        'sec_rules': sec_rules,
        'dec_rules': dec_rules,
        'stack_name': stack_name,
        'fil_audit': fil_audit,
        'dec_audit': dec_audit,
        'cfg_audit': cfg_audit,
        'dg_hostnames': dg_hostnames,
        'inventory_units': inventory_units,
        'address_dups': address_dups,
        'service_dups': service_dups,
        'note': note,
    }

def _run_panorama_audit(text: str, excluded: list, serial_to_hostname: dict):
    """
    Runs _run_panorama_device_group_audit for EVERY device-group in a
    Panorama export, with no workbook/xlsxwriter involvement - shared by
    _process_panorama (existing /generate-workbook and
    /generate-workbook-batch endpoints, unchanged behavior) and the
    mixed-vendor combined batch endpoint (api_v1/endpoints/combined.py),
    which needs a full Panorama file split into per-device-group audit
    results to fold into the shared/per-vendor tabs of ONE combined
    workbook, grouped by device group - the same way Palo's own
    add_combined_filtering_ruleset/add_combined_decryption_ruleset groups
    fleet-wide rules by device_group today.

    Returns (ok, message, results). ok=False only when there are no
    device-groups at all (malformed/empty Panorama export) - results is
    [] in that case. Otherwise ok=True and results is a list of dicts,
    one per device-group that had real data (organizational/folder
    device-groups with no rules AND no members are silently omitted,
    matching _run_panorama_device_group_audit's None-return contract).
    Each dict is shaped exactly like _run_panorama_device_group_audit's
    return value, PLUS a 'failed' key (the error message, as a string)
    if that one device-group's audit raised - callers must check for
    'failed' and treat it as a per-device-group skip, not propagate the
    exception and fail the whole batch (matches _process_panorama's
    existing per-device-group try/except behavior).
    """
    root = ET.fromstring(text)
    device_groups = pps.get_device_groups(root)
    if not device_groups:
        return False, "Panorama config detected, but no device-groups found.", []

    stacks = pps.get_template_stacks(root)
    dummy_cfg_for_parser = PaloConfiguration(ET.Element('config', {'version': 'n/a'}))
    # Scoped to the real Panorama root (unlike dummy_cfg_for_parser, which
    # only exists to borrow .parse_policy_rule) - used for Duplicate
    # Address/Service Objects, which need get_device_group_*_objects
    # against the actual <device-group> entries in this export.
    root_cfg = PaloConfiguration(root)

    results = []
    for dg in device_groups:
        try:
            audit = _run_panorama_device_group_audit(dg, root, root_cfg, dummy_cfg_for_parser, stacks, excluded, serial_to_hostname)
            if audit is None:
                continue
            results.append(audit)
        except Exception as e:
            results.append({'dg': dg, 'failed': str(e)})

    return True, "OK", results

def _process_panorama(text: str, base_stub: str, excluded: list, serial_to_hostname: dict):
    """
    Runs on the threadpool. Returns (ok, message, [(label, workbook_path), ...])
    — one entry per device-group successfully processed.

    Shared by /generate-workbook (single Panorama file submitted directly —
    see its docstring for why this path exists there too) and
    /generate-workbook-batch.
    """
    ok, msg, audits = _run_panorama_audit(text, excluded, serial_to_hostname)
    if not ok:
        return False, msg, []

    results = []
    dg_messages = []

    for audit in audits:
        dg = audit['dg']
        if audit.get('failed'):
            dg_messages.append(f"    [{dg}] FAILED: {audit['failed']}")
            continue

        try:
            fil_audit = audit['fil_audit']
            dec_audit = audit['dec_audit']
            cfg_audit = audit['cfg_audit']

            wb = PaloAssessmentWorkbookV2(f"{base_stub}__{dg}__{uuid.uuid4().hex[:6]}")

            # No per-device-group PAN-OS version source exists in a raw
            # Panorama export (version lives in Panorama's own device
            # list, not under <device-group>) - Software tab stays the
            # placeholder for this path, same as before.
            wb.create_vulnerability_ws()

            total_rules_text = f"{len(audit['sec_rules']):,} security + {len(audit['dec_rules']):,} decryption"
            wb.create_in_scope_inventory_ws(audit['inventory_units'], total_rules=total_rules_text)

            cfg_units = [(dg, audit['dg_hostnames'] or [dg], cfg_audit.cfg_findings)]
            cfg_aggregated = wb.build_aggregated_cfg_findings(cfg_units)
            name_agg_filtering = wb.build_aggregated_rule_findings_by_name(fil_audit.security_rules)
            name_agg_decryption = wb.build_aggregated_rule_findings_by_name(dec_audit.decryption_rules)

            top_findings = wb.build_top_findings([
                ('Configuration', wb.configuration_finding_data, cfg_aggregated),
                ('Filtering', wb.filtering_finding_data, name_agg_filtering),
                ('Decryption', wb.decryption_finding_data, name_agg_decryption),
            ], top_n=10)
            wb.create_top_findings_ws(top_findings, ws_name='Top 10 Findings',
                                       title=f"{dg} - Top 10 Findings")

            wb.create_combined_configuration_findings_ws(wb.configuration_finding_data, cfg_units, CFG_OVERVIEW_TEXT)
            wb.create_combined_rule_findings_ws('Filtering', '#92CDDC', 'Filtering Findings', FILTERING_OVERVIEW_TEXT,
                                                 wb.filtering_finding_data, name_agg_filtering)
            wb.create_combined_rule_findings_ws('Decryption', '#344DFB', 'Decryption Findings', DECRYPTION_OVERVIEW_TEXT,
                                                 wb.decryption_finding_data, name_agg_decryption)

            wb.add_filtering_complete_ruleset_as_reviewed(fil_audit.security_rules)
            wb.add_decryption_complete_ruleset_as_reviewed(dec_audit.decryption_rules)

            address_dup_units = [(dg, audit['address_dups'])]
            service_dup_units = [(dg, audit['service_dups'])]
            wb.create_combined_duplicate_objects_ws('Duplicate Address Objects', '#92CDDC',
                                                     'Duplicate Address Objects', address_dup_units)
            wb.create_combined_duplicate_objects_ws('Duplicate Service Objects', '#92CDDC',
                                                     'Duplicate Service Objects', service_dup_units)

            wb.create_data_caveats_ws()
            wb.save()

            results.append((dg, wb.filename))
            dg_messages.append(audit['note'])
        except Exception as e:
            dg_messages.append(f"    [{dg}] FAILED: {e}")

    if not results:
        return False, "Panorama config detected, but no device-group produced a workbook (all empty or failed).", []

    summary = f"Panorama config split into {len(results)} device-group workbook(s):\n" + "\n".join(dg_messages)
    return True, summary, results

def _process_one(filename: str, text: str, output_stub: str, excluded: list, serial_to_hostname: dict):
    if not text.lstrip().startswith('<') and '<config' not in text[:2000]:
        return False, "Not a valid Palo Alto/Panorama XML config (failed content check).", []

    if _is_panorama_text(text):
        return _process_panorama(text, output_stub, excluded, serial_to_hostname)
    return _process_standalone(text, output_stub, excluded)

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
        "suggested_untrusted": guess_wan_zones(config.zones),
    }

@router.post("/generate-workbook")
async def palo_generate(file: UploadFile = File(...), untrusted_criteria=Form(...), excluded_checks=Form(...)):
    """
    Single-file assessment. Returns one .xlsx for a standalone firewall
    config.

    If the uploaded file turns out to be a raw Panorama export (device-
    groups/templates present), this is silently rerouted to the same
    device-group-split logic /generate-workbook-batch uses, and a .zip
    (one workbook per device-group, plus a batch_summary.txt) is returned
    instead of a single .xlsx.

    This reroute exists because, before it, a Panorama config dropped
    into the single-file flow fell through to a flat XPath rule parse
    with every device-group's rules merged into one undifferentiated
    list attributed only to the literal hostname "Panorama" - no per-
    device-group/per-firewall attribution at all (confirmed against a
    real customer export: ~50 real firewalls' worth of findings collapsed
    into one "Panorama" row). /validate's is_panorama flag only drove an
    informational note in the UI, not a hard redirect - and the packaged
    standalone build's index.html has no Batch-mode UI to redirect a user
    to even if it had tried. Auto-splitting here closes the gap no matter
    which frontend or button the user used to get here.
    """
    print(f'started assessment of {file.filename}')

    if file.content_type != 'text/xml':
        return {"msg": f"Invalid file type, expected text/xml, received {file.content_type}"}

    filename = ''.join(file.filename.split(".")[:-1])
    data = await file.read()
    text = data.decode()
    excluded = json.loads(excluded_checks)
    wan      = json.loads(untrusted_criteria)

    if await run_in_threadpool(_is_panorama_text, text):
        return await _generate_panorama_zip_response(file.filename, filename, text, excluded)

    def _run_assessment():
        fil_audit = PaloAuditSecurityPolicy(text, wan_zones=wan, excluded_checks=excluded)
        cfg_audit = PaloAuditConfiguration(text, excluded_checks=excluded)
        dec_audit = PaloAuditDecryptionPolicy(text, excluded_checks=excluded)

        hostname = fil_audit.hostname or filename

        # Standalone configs carry no 'loc' device-group attribute on their
        # rules - patch both rule sets' device_group/applicable_firewalls to
        # this firewall's own hostname so the new combined-style tabs below
        # show a real label instead of "(none)". See docstring.
        _patch_standalone_rule_attribution(fil_audit.security_rules, hostname)
        _patch_standalone_rule_attribution(dec_audit.decryption_rules, hostname)

        wb = PaloAssessmentWorkbookV2(filename)

        # Software tab: always attempt a real CVE/EOL lookup for this
        # firewall's exact installed version, falling back to the old
        # placeholder row if the lookup can't be completed (no network,
        # DNS failure, etc.) - see _software_profile_or_none.
        profile = _software_profile_or_none(fil_audit.version)
        if profile is not None:
            wb.create_vulnerability_ws(
                vulnerability_findings=profile['findings'],
                installed_version=profile['installed'],
                recommended_version=profile['recommended'],
                eol_info=profile['eol'],
            )
        else:
            wb.create_vulnerability_ws()

        # In-Scope Inventory: a single-file (non-batch) run has no
        # Panorama/MSP device-inventory export to pull Model/Serial Number
        # from, so both are written blank with a cell-comment caveat
        # explaining why (see create_in_scope_inventory_ws's docstring) -
        # same limitation as the combined Primo Brands build.
        inventory_unit = {
            'device_name': hostname,
            'model': '',
            'model_note': (
                "Model is not present in a standard Palo Alto firewall configuration export "
                "(running-config.xml/device-state export) - only a Panorama or MSP device-"
                "inventory export carries it. Left blank here, not a report-generation gap."
            ),
            'pan_os': fil_audit.version or '',
            'serial': '',
            'serial_note': (
                "Serial Number is not present in a standard Palo Alto firewall configuration "
                "export - only a Panorama or MSP device-inventory export carries it. Left "
                "blank here, not a report-generation gap."
            ),
            'mgmt_address': fil_audit.management_address or '',
            # Same as _process_standalone's inventory_unit above - a
            # standalone Palo config has no device-group concept.
            'device_group': 'N/A',
            'template': '',
            'gp_agent': 'N/A',
            'config_date': '',
            'ha': 'Yes' if fil_audit.ha_enabled else ('No' if fil_audit.ha_enabled is False else 'Unknown'),
        }
        total_rules_text = f"{len(fil_audit.security_rules):,} security + {len(dec_audit.decryption_rules):,} decryption"
        wb.create_in_scope_inventory_ws([inventory_unit], total_rules=total_rules_text)

        # Compute every sheet's aggregated findings up front so "Top 10
        # Findings" can sit right after In-Scope Inventory (reads like an
        # executive summary near the front of the workbook) while reusing
        # the exact same aggregated dicts the full Configuration/
        # Filtering/Decryption sheets below are built from.
        cfg_units = [(hostname, [hostname], cfg_audit.cfg_findings)]
        cfg_aggregated = wb.build_aggregated_cfg_findings(cfg_units)
        name_agg_filtering = wb.build_aggregated_rule_findings_by_name(fil_audit.security_rules)
        name_agg_decryption = wb.build_aggregated_rule_findings_by_name(dec_audit.decryption_rules)

        software_candidates = []
        if profile is not None and fil_audit.version:
            software_candidates = pvl.build_software_top_finding_candidates({fil_audit.version: [hostname]})

        top_findings = wb.build_top_findings([
            ('Configuration', wb.configuration_finding_data, cfg_aggregated),
            ('Filtering', wb.filtering_finding_data, name_agg_filtering),
            ('Decryption', wb.decryption_finding_data, name_agg_decryption),
        ], top_n=10, extra_candidates=software_candidates)
        wb.create_top_findings_ws(top_findings, ws_name='Top 10 Findings',
                                   title=f"{hostname} - Top 10 Findings")

        wb.create_combined_configuration_findings_ws(wb.configuration_finding_data, cfg_units, CFG_OVERVIEW_TEXT)
        wb.create_combined_rule_findings_ws('Filtering', '#92CDDC', 'Filtering Findings', FILTERING_OVERVIEW_TEXT,
                                             wb.filtering_finding_data, name_agg_filtering)
        wb.create_combined_rule_findings_ws('Decryption', '#344DFB', 'Decryption Findings', DECRYPTION_OVERVIEW_TEXT,
                                             wb.decryption_finding_data, name_agg_decryption)

        wb.add_filtering_complete_ruleset_as_reviewed(fil_audit.security_rules)
        wb.add_decryption_complete_ruleset_as_reviewed(dec_audit.decryption_rules)

        # Duplicate Address/Service Objects: scoped to this firewall's own
        # object set (single unit, matching the sample's per-device layout).
        address_dup_units = [(hostname, PaloAssessmentWorkbookV2.find_duplicate_object_values(fil_audit.get_address_objects()))]
        service_dup_units = [(hostname, PaloAssessmentWorkbookV2.find_duplicate_object_values(fil_audit.get_service_objects()))]
        wb.create_combined_duplicate_objects_ws('Duplicate Address Objects', '#92CDDC',
                                                 'Duplicate Address Objects', address_dup_units)
        wb.create_combined_duplicate_objects_ws('Duplicate Service Objects', '#92CDDC',
                                                 'Duplicate Service Objects', service_dup_units)

        # Must be called last, after every other create_*_ws call above
        # that might register a caveat (currently In-Scope Inventory's
        # Model/Serial Number notes) via _write_comment_and_log, so
        # self._caveats is complete by the time this tab renders it.
        wb.create_data_caveats_ws()

        wb.save()
        return wb

    wb = await run_in_threadpool(_run_assessment)

    print(f'finished assessment of {file.filename}')

    headers = {'Content-Disposition': f'attachment; filename={filename}'}
    return FileResponse(wb.filename, headers=headers, status_code=200, filename=filename,
                        background=BackgroundTask(remove_file, wb.filename))

async def _generate_panorama_zip_response(display_name: str, output_stub: str, text: str, excluded: list):
    """
    Shared by /generate-workbook (a lone Panorama file dropped into the
    single-file flow - no sibling per-firewall files exist to resolve
    serials to hostnames, so serial_to_hostname is empty here, unlike the
    batch endpoint) to produce the same device-group-split .zip output
    /generate-workbook-batch would for this same file.
    """
    batch_dir = tempfile.mkdtemp(prefix="palo_panorama_")
    zip_path = os.path.join(batch_dir, "firewall_assessment_batch.zip")

    try:
        ok, msg, wb_entries = await run_in_threadpool(_process_one, display_name, text, output_stub, excluded, {})
    except Exception as e:
        ok, msg, wb_entries = False, f"Unhandled error during assessment: {e}", []

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        if ok and wb_entries:
            for label, wb_path in wb_entries:
                safe_label = "".join(c if c.isalnum() or c in "-_." else "_" for c in str(label))
                zf.write(wb_path, arcname=f"{safe_label}.xlsx")
                remove_file(wb_path)
            summary = f"[OK] {display_name}: {msg}"
        else:
            summary = f"[SKIPPED] {display_name}: {msg}"
        header = (
            f"Firewall Assessment Batch Summary\n"
            f"Panorama config detected in single-file upload - automatically split into "
            f"per-device-group workbooks (see /generate-workbook's docstring).\n"
            + "-" * 60 + "\n"
        )
        zf.writestr("batch_summary.txt", header + summary + "\n")

    print(f'finished assessment of {display_name} (Panorama, auto-split to zip)')

    headers = {'Content-Disposition': 'attachment; filename=firewall_assessment_batch.zip'}
    return FileResponse(zip_path, headers=headers, status_code=200,
                        filename="firewall_assessment_batch.zip", media_type="application/zip",
                        background=BackgroundTask(remove_dir, batch_dir))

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
                ok, msg, wb_entries = await run_in_threadpool(
                    _process_one, display_name, text, unique_stub, excluded, serial_to_hostname
                )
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
