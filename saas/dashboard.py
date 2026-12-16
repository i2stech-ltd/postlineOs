from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse

router = APIRouter(include_in_schema=False)
_STATIC = Path(__file__).resolve().parent / "static"
_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}
_PAGE_HEADERS = {
    **_HEADERS,
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "Referrer-Policy": "no-referrer",
}


@router.get("/", response_class=FileResponse)
def dashboard() -> FileResponse:
    return FileResponse(
        _STATIC / "index.html", media_type="text/html", headers=_PAGE_HEADERS
    )


@router.get("/assets/saas/dashboard.css", response_class=FileResponse)
def dashboard_styles() -> FileResponse:
    return FileResponse(
        _STATIC / "dashboard.css", media_type="text/css", headers=_HEADERS
    )


@router.get("/assets/saas/dashboard.js", response_class=FileResponse)
def dashboard_script() -> FileResponse:
    return FileResponse(
        _STATIC / "dashboard.js", media_type="text/javascript", headers=_HEADERS
    )


@router.get("/assets/saas/logo.svg", response_class=FileResponse)
def dashboard_logo() -> FileResponse:
    return FileResponse(
        _STATIC / "logo.svg", media_type="image/svg+xml", headers=_HEADERS
    )
