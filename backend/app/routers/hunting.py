"""Findings and the directed IP topology."""

from fastapi import APIRouter

from .. import service
from ..models import Findings, Identifier, Topology

router = APIRouter(prefix="/api/captures", tags=["탐지"])


@router.get("/{capture_id}/findings", response_model=Findings)
def list_findings(capture_id: Identifier):
    return {"items": service.findings(capture_id)}


@router.get("/{capture_id}/topology", response_model=Topology)
def topology(capture_id: Identifier, filter: str = ""):
    return service.topology(capture_id, filter)
