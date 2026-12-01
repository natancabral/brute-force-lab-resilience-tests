"""Explicit OpenAPI/Swagger UI routes, for consistency with java-api
(springdoc, serving at /swagger-ui.html and /v3/api-docs) and golang-api
(hand-rolled swagger.go at /swagger-ui/ and /v3/api-docs). FastAPI already
serves its own Swagger UI at /docs and the spec at /openapi.json; these
routes are aliases on top of the same `app.openapi()` document so all four
sibling APIs are reachable the same way.

These routes are intentionally public: no auth dependency, no rate limit, no
IP-ban enforcement - exempted the same way /health is, and excluded from the
strict CSP by middleware.py's `_is_docs_path` check (see that module's
docstring for the CSP bug this avoids).
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

router = APIRouter(include_in_schema=False)


@router.get("/v3/api-docs")
async def openapi_doc(request: Request) -> JSONResponse:
    return JSONResponse(request.app.openapi())


@router.get("/swagger-ui.html")
async def swagger_ui_html() -> HTMLResponse:
    return get_swagger_ui_html(openapi_url="/v3/api-docs", title="python-api - Swagger UI")


@router.get("/swagger-ui/")
async def swagger_ui_slash() -> HTMLResponse:
    return get_swagger_ui_html(openapi_url="/v3/api-docs", title="python-api - Swagger UI")


@router.get("/swagger-ui")
async def swagger_ui_no_slash() -> RedirectResponse:
    return RedirectResponse(url="/swagger-ui/")
