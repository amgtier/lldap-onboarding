"""Internal HTTP REST API for the provisioner service.

Binds only inside Docker's internal network (never exposed publicly).
Exposes ONLY:
- GET /healthz
- POST /internal/check
- POST /internal/redeem
"""

from __future__ import annotations

import logging

import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from onboarding.config import ProvisionerConfig
from onboarding.db import InviteDB
from onboarding.lldap_client import LLDAPClient
from onboarding.provisioner_service import ProvisionerService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


class CheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str


class RedeemRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str
    username: str
    forward_email: str
    password: str


def create_provisioner_app(
    config: ProvisionerConfig | None = None,
    db: InviteDB | None = None,
    lldap: LLDAPClient | None = None,
) -> FastAPI:
    cfg = config or ProvisionerConfig.from_env()
    invite_db = db or InviteDB(cfg.db_path)
    lldap_client = lldap or LLDAPClient.from_config(cfg)
    service = ProvisionerService(cfg, invite_db, lldap_client)

    app = FastAPI(title="Onboarding Provisioner", docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(RequestValidationError)
    async def redacted_validation_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        # Never echo `input` values (may contain password or token)
        fields = [
            ".".join(str(part) for part in err.get("loc", ()))
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "ok": False,
                "error_code": "validation_error",
                "message": "Invalid request payload.",
                "fields": fields,
            },
        )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/internal/check")
    def check_token(payload: CheckRequest) -> JSONResponse:
        result = service.check(payload.token)
        return JSONResponse(
            status_code=result.status_code,
            content={
                "valid": result.valid,
                "reason": result.reason,
                "invited_email": result.invited_email,
                "expires_at": result.expires_at,
            },
        )

    @app.post("/internal/redeem")
    def redeem_token(payload: RedeemRequest) -> JSONResponse:
        result = service.redeem(
            token=payload.token,
            username=payload.username,
            forward_email=payload.forward_email,
            password=payload.password,
        )
        return JSONResponse(
            status_code=result.status_code,
            content={
                "ok": result.ok,
                "error_code": result.error_code,
                "message": result.message,
                "email": result.email,
                "forward_email": result.forward_email,
            },
        )

    return app


def main() -> None:
    cfg = ProvisionerConfig.from_env()
    app = create_provisioner_app(cfg)
    uvicorn.run(
        app,
        host=cfg.host,
        port=cfg.port,
        access_log=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
