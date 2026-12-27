"""Single-file multipart ingestion without Starlette's default 1 MB disk spill."""

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from .. import service
from ..models import CaptureList, UploadResult
from ..service import CaptureError

router = APIRouter(prefix="/api/captures", tags=["캡처"])
MAX_REQUEST_BYTES = service.MAX_BYTES + 64 * 1024
UPLOAD_SCHEMA = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["file"],
                    "properties": {"file": {"type": "string", "format": "binary"}},
                }
            }
        },
    }
}


class MemoryForm(MultiPartParser):
    # The entire request is bounded before parser.write, so rollover cannot occur.
    spool_max_size = MAX_REQUEST_BYTES + 1
    finished = False
    file_bytes = 0
    header_bytes = 0

    def on_end(self):
        self.finished = True

    def _header(self, size):
        self.header_bytes += size
        if self.header_bytes > 8192:
            raise MultiPartException("Headers too long")

    def on_header_field(self, data, start, end):
        self._header(end - start)
        super().on_header_field(data, start, end)

    def on_header_value(self, data, start, end):
        self._header(end - start)
        super().on_header_value(data, start, end)

    def on_part_data(self, data, start, end):
        self.file_bytes += end - start
        if self.file_bytes > service.MAX_BYTES:
            raise CaptureError("20 MB 이하의 파일을 선택하세요.", "FILE_TOO_LARGE", 413)
        super().on_part_data(data, start, end)


async def _bounded_body(request: Request):
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_REQUEST_BYTES:
            raise CaptureError("업로드 제한을 초과했습니다.", "FILE_TOO_LARGE", 413)
        yield chunk


async def _receive_file(request: Request):
    if (
        request.headers.get("content-type", "").split(";")[0].strip().lower()
        != "multipart/form-data"
    ):
        raise CaptureError("파일 한 개를 첨부하세요.", "INVALID_MULTIPART")
    try:
        length = int(request.headers.get("content-length", "0"))
        if length < 0:
            raise ValueError
    except ValueError as exc:
        raise CaptureError("요청 크기를 확인하세요.", "INVALID_LENGTH") from exc
    if length > MAX_REQUEST_BYTES:
        raise CaptureError("업로드 제한을 초과했습니다.", "FILE_TOO_LARGE", 413)
    parser = MemoryForm(
        request.headers, _bounded_body(request), max_files=1, max_fields=0
    )
    try:
        form = await parser.parse()
    except CaptureError:
        raise
    except (MultiPartException, ValueError, LookupError) as exc:
        raise CaptureError("파일 첨부 형식을 확인하세요.", "INVALID_MULTIPART") from exc
    try:
        upload = form.get("file")
        if (
            not parser.finished
            or not isinstance(upload, UploadFile)
            or not upload.filename
        ):
            raise CaptureError(
                "file 항목에 캡처 한 개를 첨부하세요.", "INVALID_MULTIPART"
            )
        return upload.filename, await upload.read(service.MAX_BYTES + 1)
    finally:
        await form.close()


@router.get("", response_model=CaptureList)
def library():
    return {"items": service.captures()}


@router.post(
    "/upload", response_model=UploadResult, status_code=201, openapi_extra=UPLOAD_SCHEMA
)
async def upload_capture(request: Request):
    # Serialize large decodes to bound peak resident memory. Read-only requests stay available.
    async with request.app.state.upload_slot:
        filename, data = await _receive_file(request)
        return await run_in_threadpool(service.analyze, filename, data)
