from fastapi import APIRouter

from api.api_v1.endpoints import palo
from api.api_v1.endpoints import fortinet
from api.api_v1.endpoints import asa
from api.api_v1.endpoints import sanitizer
from api.api_v1.endpoints import combined

router = APIRouter()
router.include_router(palo.router,      prefix="/palo",      tags=["palo"])
router.include_router(fortinet.router,  prefix="/fortinet",  tags=["fortinet"])
router.include_router(asa.router,       prefix="/asa",       tags=["asa"])
router.include_router(sanitizer.router, prefix="/sanitizer", tags=["sanitizer"])
router.include_router(combined.router,  prefix="/batch",     tags=["batch"])