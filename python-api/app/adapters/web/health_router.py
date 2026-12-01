from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from app.adapters.web.deps import require_admin_or_loopback

router = APIRouter(tags=["health"])


@router.get("/health")
async def health() -> dict:
    return {"status": "UP"}


@router.get("/ready")
async def ready(request: Request) -> dict:
    db = request.app.state.db
    ok = db.ping()
    if not ok:
        from fastapi.responses import JSONResponse

        return JSONResponse(status_code=503, content={"status": "DOWN"})
    return {"status": "READY"}


@router.get("/metrics", dependencies=[Depends(require_admin_or_loopback)])
async def metrics(request: Request) -> dict:
    m = request.app.state.metrics
    return {
        "requests_total": m.requests_total,
        "rate_limited_total": m.rate_limited_total,
        "unauthorized_total": m.unauthorized_total,
        "lockouts_total": m.lockouts_total,
    }
