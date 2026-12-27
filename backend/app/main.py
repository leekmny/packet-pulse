"""Local-only application for synthetic fixtures and user-selected offline files."""

import asyncio
import sqlite3
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .bpf_filter import FilterError
from .database import ROOT, connection, init_db
from .routers import captures, hunting, packets, streams
from .service import CaptureError

ORIGINS = [
    f"http://{host}:{port}"
    for port in (5105, 8106)
    for host in ("localhost", "127.0.0.1")
]


@asynccontextmanager
async def lifespan(app):
    init_db()
    app.state.upload_slot = asyncio.Semaphore(1)
    yield


def error(status, code, message, **fields):
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message, **fields}},
    )


class LocalRequests:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["method"] == "POST":
            origin = Request(scope).headers.get("origin")
            if origin is not None and origin not in ORIGINS:
                return await error(403, "ORIGIN_DENIED", "로컬 콘솔에서 업로드하세요.")(
                    scope, receive, send
                )
        return await self.app(scope, receive, send)


app = FastAPI(title="Packet Pulse", lifespan=lifespan)
app.add_middleware(LocalRequests)
app.add_middleware(
    TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"]
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["content-type"],
)


@app.exception_handler(CaptureError)
async def capture_error(request, exc):
    return error(exc.status, exc.code, exc.message)


@app.exception_handler(FilterError)
async def filter_error(request, exc):
    return error(400, "INVALID_FILTER", str(exc), position=exc.position)


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    return error(400, "INVALID_REQUEST", "캡처 번호와 요청 범위를 확인하세요.")


@app.exception_handler(HTTPException)
async def http_error(request, exc):
    return error(exc.status_code, "HTTP_ERROR", "요청 주소와 형식을 확인하세요.")


@app.exception_handler(sqlite3.OperationalError)
@app.exception_handler(OSError)
async def storage_error(request, exc):
    return error(503, "STORAGE_ERROR", "로컬 캡처 저장소를 확인하세요.")


@app.get("/api/health")
def health():
    with connection() as db:
        count = db.execute("SELECT COUNT(*) FROM captures").fetchone()[0]
    return {"status": "ok", "captures": count}


for module in (captures, packets, streams, hunting):
    app.include_router(module.router)

bundle = ROOT / "frontend" / "dist"
if (bundle / "index.html").is_file():
    app.mount("/", StaticFiles(directory=bundle, html=True), name="console")
