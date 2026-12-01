"""Separate FastAPI service that verifies capability tokens before running any tool."""

from __future__ import annotations

from typing import Any

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from guard.canonicalize import CanonicalizationError, canonicalize_arguments
from guard.capability import CapabilityError, CapabilityVerifier
from guard.tools import TOOL_SCHEMAS
from tool_service.backend import ToolBackend, ToolError


class ToolCallBody(BaseModel):
    token: str
    arguments: dict[str, Any]


def create_app(verifier: CapabilityVerifier, backend: ToolBackend) -> FastAPI:
    app = FastAPI(title="AgentTaint tool service")

    @app.post("/tools/{tool}")
    def call_tool(tool: str, body: ToolCallBody) -> dict[str, Any]:
        schema = TOOL_SCHEMAS.get(tool)
        if schema is None:
            raise HTTPException(status_code=404, detail="unknown tool")
        try:
            verifier.verify(body.token, tool, body.arguments, schema)
            canonical = canonicalize_arguments(body.arguments, schema)
        except (CapabilityError, CanonicalizationError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        try:
            return {"result": backend.run(tool, canonical)}
        except ToolError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    return app


class ToolServiceError(Exception):
    """The tool service refused or failed the call."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(f"{status_code}: {detail}")
        self.status_code = status_code


class ToolClient:
    """Calls the tool service over HTTP (or any httpx-compatible client, e.g. TestClient)."""

    def __init__(self, http: httpx.Client | TestClient) -> None:
        self._http = http

    def call(self, tool: str, arguments: dict[str, Any], token: str) -> Any:
        response = self._http.post(f"/tools/{tool}", json={"token": token, "arguments": arguments})
        if response.status_code != 200:
            raise ToolServiceError(response.status_code, str(response.json().get("detail")))
        return response.json()["result"]
