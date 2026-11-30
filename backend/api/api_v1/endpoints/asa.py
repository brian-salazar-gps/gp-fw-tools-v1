from fastapi import APIRouter, File, UploadFile, Form
from fastapi.responses import FileResponse, JSONResponse
from fastapi.concurrency import run_in_threadpool
from starlette.background import BackgroundTask, BackgroundTasks
from typing import List
from api.lib.asa.AsaConfig import AsaConfig
from api.lib.asa.AsaFilteringAssessment import FilteringAssessment
from api.lib.asa.AsaGlobalAsessment import GlobalAssessment
from api.lib.asa.AsaAssessmentWorkbook import AsaAssessmentWorkbook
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
async def asa_generate(background_tasks: BackgroundTasks, file: UploadFile = File(...),
                       untrusted_criteria=Form(...), excluded_checks=Form(...)):
    print(f'started assessment of {file.filename}')

    if not file.content_type.startswith('text/'):
        return {"msg": f"Invalid file type, expected a text file, received {file.content_type}"}

    filename = ''.join(file.filename.split(".")[:-1])
    data = await file.read()
    text = data.decode()
    excluded = json.loads(excluded_checks)
    wan      = json.loads(untrusted_criteria)

    def _run_assessment():
        cfg = GlobalAssessment(text, excluded_checks=excluded)
        fil = FilteringAssessment(text, untrusted_interfaces=wan, excluded_checks=excluded)

        wb = AsaAssessmentWorkbook(filename)
        wb.create_vulnerability_ws()
        wb.create_summary_worksheet("Configuration Findings Summary", "Configuration", cfg)
        wb.create_summary_worksheet("Filtering Findings Summary", "Filtering", fil)
        wb.create_filtering_ruleset_ws("Complete Firewall Ruleset As Reviewed", "Filtering Policy", fil)
        wb.create_cfg_review_ws("Configuration Items For Review", "Configuration Review Items", cfg)
        wb.create_fw_review_ws("Firewall Policy Items For Review", "Filtering Review Items", fil)
        wb.create_duplicate_object_ws("Duplicated Object List Items", "Duplicate Objects", cfg.duplicate_objects)
        wb.save()
        return wb, cfg, fil

    wb, cfg, fil = await run_in_threadpool(_run_assessment)

    print(f'finished assessment of {file.filename}')

    headers = {'Content-Disposition': f'attachment; filename={filename}'}
    background_tasks.add_task(wb.delete)
    background_tasks.add_task(cfg.delete_temporary_config_file)
    background_tasks.add_task(fil.delete_temporary_config_file)

    return FileResponse(path=wb.filename, headers=headers, status_code=200, filename=filename)

@router.post("/generate-workbook-batch")
async def asa_generate_batch(files: List[UploadFile] = File(...), excluded_checks=Form(...)):
    """
    Batch version of /generate-workbook. See palo.py's generate-workbook-batch
    for full behavior notes (shared pattern across vendors).

    Note: AsaConfig writes a temp .txt to lib/asa/output/<filename>.txt keyed
    by filename, and FilteringAssessment/GlobalAssessment each re-parse their
    own temp copy internally. Each file in the batch is given a unique stub
    to avoid collisions when multiple input files share a base name, and all
    three temp files (config, cfg-assessment, fil-assessment copies) are
    cleaned up per-file as soon as that file's workbook is zipped.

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
        probe = AsaConfig(text, filename=output_stub)
        try:
            if not probe.interfaces:
                return False, "Invalid configuration, interfaces not found.", None
            if not probe.acls:
                return False, "Invalid configuration, firewall rules not found.", None

            interface_names = [i.text[10:] for i in probe.interfaces]
            untrusted = guess_wan_zones(interface_names)
        finally:
            probe.delete_temporary_config_file()

        cfg = GlobalAssessment(text, excluded_checks=excluded)
        fil = FilteringAssessment(text, untrusted_interfaces=untrusted, excluded_checks=excluded)

        try:
            wb = AsaAssessmentWorkbook(output_stub)
            wb.create_vulnerability_ws()
            wb.create_summary_worksheet("Configuration Findings Summary", "Configuration", cfg)
            wb.create_summary_worksheet("Filtering Findings Summary", "Filtering", fil)
            wb.create_filtering_ruleset_ws("Complete Firewall Ruleset As Reviewed", "Filtering Policy", fil)
            wb.create_cfg_review_ws("Configuration Items For Review", "Configuration Review Items", cfg)
            wb.create_fw_review_ws("Firewall Policy Items For Review", "Filtering Review Items", fil)
            wb.create_duplicate_object_ws("Duplicated Object List Items", "Duplicate Objects", cfg.duplicate_objects)
            wb.save()
            return True, "OK", wb.filename
        finally:
            cfg.delete_temporary_config_file()
            fil.delete_temporary_config_file()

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
