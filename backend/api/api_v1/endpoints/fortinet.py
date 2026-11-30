from fastapi import APIRouter, File, UploadFile, Form
from fastapi.responses import FileResponse, JSONResponse
from fastapi.concurrency import run_in_threadpool
from starlette.background import BackgroundTask
from typing import List
from api.lib.fortinet.FortinetConfig import FortinetConfig
from api.lib.fortinet.FortinetFilteringAssessment import FortinetFilteringAssessment
from api.lib.fortinet.FortinetGlobalAssessment import FortinetGlobalAssessment
from api.lib.fortinet.FortinetAssessmentWorkbook import FortinetAssessmentWorkbook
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

    def _run_assessment():
        cfg = FortinetGlobalAssessment(lines, excluded_checks=excluded)
        fil = FortinetFilteringAssessment(lines, wan_interfaces=wan, excluded_checks=excluded)

        wb = FortinetAssessmentWorkbook(filename)
        wb.create_vulnerability_ws()
        wb.create_summary_worksheet("Configuration Findings Summary", "Configuration", cfg)
        wb.create_summary_worksheet("Filtering Findings Summary", "Filtering", fil)
        wb.create_filtering_ruleset_worksheet("Complete Firewall Ruleset As Reviewed", "Filtering Policy", fil.firewall_rules)
        wb.create_fw_review_ws("Firewall Policy Items For Review", "Filtering Review Items", fil)
        wb.create_cfg_review_ws("Configuration Items For Review", "Configuration Review Items", cfg)
        wb.create_duplicate_object_ws("Duplicated Object List Items", "Duplicate Objects", cfg.duplicate_objects)
        wb.save()
        return wb

    wb = await run_in_threadpool(_run_assessment)

    print(f'finished assessment of {file.filename}')

    headers = {'Content-Disposition': f'attachment; filename={filename}'}
    return FileResponse(path=wb.filename, headers=headers, status_code=200, filename=filename,
                        background=BackgroundTask(remove_file, wb.filename))

@router.post("/generate-workbook-batch")
async def fortinet_generate_batch(files: List[UploadFile] = File(...), excluded_checks=Form(...)):
    """
    Batch version of /generate-workbook. See palo.py's generate-workbook-batch
    for full behavior notes (shared pattern across vendors).
    """
    excluded = json.loads(excluded_checks)

    batch_dir = tempfile.mkdtemp(prefix="fortinet_batch_")
    zip_path = os.path.join(batch_dir, "firewall_assessment_batch.zip")
    summary_lines = []
    succeeded = 0
    failed = 0

    def _process_one(lines, output_stub: str):
        config = FortinetConfig(lines)
        if not config.hostname:
            return False, "Invalid configuration, hostname not found.", None
        if not config.firewall_rules:
            return False, "Invalid configuration, firewall rules not found.", None

        wan_interfaces = guess_wan_zones(config.interfaces)

        cfg = FortinetGlobalAssessment(lines, excluded_checks=excluded)
        fil = FortinetFilteringAssessment(lines, wan_interfaces=wan_interfaces, excluded_checks=excluded)

        wb = FortinetAssessmentWorkbook(output_stub)
        wb.create_vulnerability_ws()
        wb.create_summary_worksheet("Configuration Findings Summary", "Configuration", cfg)
        wb.create_summary_worksheet("Filtering Findings Summary", "Filtering", fil)
        wb.create_filtering_ruleset_worksheet("Complete Firewall Ruleset As Reviewed", "Filtering Policy", fil.firewall_rules)
        wb.create_fw_review_ws("Firewall Policy Items For Review", "Filtering Review Items", fil)
        wb.create_cfg_review_ws("Configuration Items For Review", "Configuration Review Items", cfg)
        wb.create_duplicate_object_ws("Duplicated Object List Items", "Duplicate Objects", cfg.duplicate_objects)
        wb.save()

        wan_note = f" (auto-detected WAN interfaces: {', '.join(wan_interfaces) if wan_interfaces else 'none found'})"
        return True, "OK" + wan_note, wb.filename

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
