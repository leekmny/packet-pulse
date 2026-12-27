"""Display filter validation and packet inspection."""

from typing import Annotated

from fastapi import APIRouter, Query

from .. import service
from ..bpf_filter import compile_filter
from ..models import Identifier, PacketDetail, PacketPage

router = APIRouter(prefix="/api", tags=["패킷"])


@router.get("/filters/validate")
def validate_filter(filter: str = ""):
    compile_filter(filter)
    return {"valid": True}


@router.get("/captures/{capture_id}/packets", response_model=PacketPage)
def list_packets(
    capture_id: Identifier,
    filter: str = "",
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    offset: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
):
    return service.packets(capture_id, filter, limit, offset)


@router.get("/captures/{capture_id}/packets/{frame_no}", response_model=PacketDetail)
def inspect_frame(capture_id: Identifier, frame_no: Identifier):
    return service.packet(capture_id, frame_no)
