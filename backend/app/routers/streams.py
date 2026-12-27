"""Direction-aware TCP follow for a single capture."""

from typing import Annotated

from fastapi import APIRouter, Path

from .. import service
from ..models import Identifier, Stream

router = APIRouter(prefix="/api/captures", tags=["TCP 스트림"])


@router.get("/{capture_id}/streams/{stream_key}", response_model=Stream)
def follow(capture_id: Identifier, stream_key: Annotated[str, Path(max_length=256)]):
    return service.stream(capture_id, stream_key)
