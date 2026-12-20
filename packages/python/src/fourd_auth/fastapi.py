"""FastAPI router for 4D Auth.

    from fastapi import FastAPI, Depends
    from fourd_auth import FourD, SQLStore
    from fourd_auth.fastapi import fourd_router

    app.include_router(fourd_router(fourd, get_current_user), prefix="/api/4d")

`get_current_user` is your own FastAPI dependency. It returns a dict with "id"
(and optionally "name" and "display_name"), or None when nobody is signed in.
"""
from __future__ import annotations

import json
from typing import Any, Callable

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .core import FourD


def fourd_router(fourd: FourD, get_user: Callable[..., Any]) -> APIRouter:
    router = APIRouter()

    @router.post("/{action}")
    async def fourd_endpoint(action: str, request: Request, user: Any = Depends(get_user)) -> JSONResponse:
        raw = await request.body()
        if len(raw) > 32_000:
            return JSONResponse({"ok": False, "error": "bad_request", "message": "Request too large"}, status_code=400)
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            return JSONResponse({"ok": False, "error": "bad_request", "message": "Body must be JSON"}, status_code=400)
        status, data = await run_in_threadpool(fourd.handle, action, user, body)
        return JSONResponse(data, status_code=status, headers={"cache-control": "no-store"})

    return router
