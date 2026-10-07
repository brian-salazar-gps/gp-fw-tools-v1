"""Standalone entry point: Config Sanitizer only.

Split out of main.py so the Sanitizer can run as its own service on its
own port, independent of the Assessment Tool. Shares the same api/lib
code as the combined app (main.py) — nothing in api/ was duplicated.
"""
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from api.api_v1.endpoints import sanitizer

app = FastAPI(title="GuidePoint Security — Firewall Config Sanitizer")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"])

app.include_router(sanitizer.router, prefix="/api/v1/sanitizer", tags=["sanitizer"])

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")

@app.get("/")
async def root():
    return FileResponse(os.path.join(STATIC_DIR, "sanitizer.html"))

@app.get("/health")
async def health():
    return {"status": "ok", "tool": "sanitizer"}

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
