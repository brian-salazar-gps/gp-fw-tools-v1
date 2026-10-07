from fastapi import APIRouter, File, UploadFile, Form
from fastapi.responses import JSONResponse
from fastapi.concurrency import run_in_threadpool
from api.lib.sanitizer import sanitize, detect_vendor

router = APIRouter()

@router.post("/sanitize")
async def sanitize_config(file: UploadFile = File(...), vendor: str = Form(default="")):
    data = await file.read()
    # Try UTF-8 first, fall back to latin-1 for ASA configs with non-ASCII chars
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")

    forced_vendor = vendor.strip() if vendor.strip() else None

    try:
        result, summary = await run_in_threadpool(sanitize, text, forced_vendor)
    except ValueError as e:
        return JSONResponse(status_code=422, content={"error": str(e)})
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": f"Sanitization failed: {e}"})

    return JSONResponse(content={"sanitized": result, "summary": summary})
