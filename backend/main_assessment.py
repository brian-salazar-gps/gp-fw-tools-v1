"""Standalone entry point: Assessment Tool only (Palo Alto, Fortinet, Cisco ASA).

Split out of main.py so the Assessment Tool can run as its own service on
its own port, independent of the Config Sanitizer. Shares the same
api/lib code as the combined app (main.py) — nothing in api/ was
duplicated.
"""
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from api.api_v1.endpoints import palo, fortinet, asa

app = FastAPI(title="GuidePoint Security — Firewall Assessment Tool")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"])

app.include_router(palo.router,     prefix="/api/v1/palo",     tags=["palo"])
app.include_router(fortinet.router, prefix="/api/v1/fortinet", tags=["fortinet"])
app.include_router(asa.router,      prefix="/api/v1/asa",      tags=["asa"])

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")

@app.get("/")
async def root():
    return FileResponse(os.path.join(STATIC_DIR, "assessment.html"))

@app.get("/health")
async def health():
    return {"status": "ok", "tool": "assessment"}

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
