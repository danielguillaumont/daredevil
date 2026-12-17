"""Radar API (FastAPI): hosts, frames, findings, cases, scorecards and Verdict case files.

Offline by default: ``create_app`` takes a fixture directory (the ``demo`` scenario unless told
otherwise) and never needs Azure. With no fixture and a configured workspace it reads live data
through ``LogAnalyticsSource``. Everything here is read-only: there are no POST routes, and
Verdict only *recommends* containment.

The built web UI (``web/dist``) is served at ``/`` when present.

With a token (required when bound off loopback, ``require_token``), every ``/api/`` route but
``/api/health`` needs ``Authorization: Bearer <token>`` or the cookie that ``/auth?t=<token>``
sets for a browser.
"""

from __future__ import annotations

import hmac
import json
import threading
from collections.abc import Awaitable, Callable, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from daredevil import __version__
from daredevil.config import Settings, detections_dir, fixtures_dir, project_root
from daredevil.detections.registry import load_detections
from daredevil.detections.runner import hunt_window
from daredevil.models import CaseFile
from daredevil.radar.state import RadarSnapshot, build_snapshot
from daredevil.sources import open_source
from daredevil.sources.fixture import FixtureSource

DEFAULT_SCENARIO = "demo"


def default_offline(settings: Settings) -> Path:
    return fixtures_dir(settings) / DEFAULT_SCENARIO


def load_snapshot(settings: Settings, offline: Path | None, since_hours: float) -> RadarSnapshot:
    source = open_source(settings, offline)
    description = ""
    window = timedelta(hours=since_hours)
    if isinstance(source, FixtureSource):
        description = source.manifest.description
        if source.manifest.hunt_hours:
            window = timedelta(hours=source.manifest.hunt_hours)
    start, end = hunt_window(source, window)
    detections = load_detections(detections_dir(settings))
    return build_snapshot(source, settings, detections, start, end, description=description)


def load_scorecards(docs: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, name in (("lab", "scorecard.json"), ("simulated", "scorecard-simulated.json")):
        path = docs / name
        out[key] = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    return out


class RadarService:
    """Builds the snapshot once (lazily, thread-safe) and caches Verdict case files."""

    def __init__(
        self,
        settings: Settings,
        offline: Path | None,
        snapshot: RadarSnapshot | None = None,
    ) -> None:
        self.settings = settings
        self.offline = offline
        self._snapshot = snapshot
        self._verdicts: dict[str, CaseFile] = {}
        self._lock = threading.Lock()

    def snapshot(self) -> RadarSnapshot:
        with self._lock:
            if self._snapshot is None:
                self._snapshot = load_snapshot(
                    self.settings, self.offline, self.settings.hunt.since_hours
                )
            return self._snapshot

    def verdict(self, case_id: str) -> CaseFile:
        """The case's Verdict case file (offline unless a model credential is configured)."""
        from daredevil.verdict.llm import verdict_for

        snap = self.snapshot()
        if snap.case(case_id) is None:
            raise KeyError(case_id)
        if case_id not in self._verdicts:
            self._verdicts[case_id] = verdict_for(
                snap,
                case_id,
                self.settings,
                source_factory=lambda: open_source(self.settings, self.offline),
            )
        return self._verdicts[case_id]


LOCAL_HOSTS = ("127.0.0.1", "localhost")
LOOPBACK_BINDS = frozenset({"127.0.0.1", "localhost", "::1"})
TOKEN_COOKIE = "daredevil_token"  # noqa: S105 - a cookie name, not a secret
OPEN_PATHS = frozenset({"/api/health", "/auth"})


class TokenError(ValueError):
    """The API token is missing or too weak for the bind address."""


def require_token(bind: str, token: str | None, min_chars: int) -> str | None:
    """The token to enforce. Off loopback one is mandatory (threat model T4).

    On loopback a token is optional; when given it is enforced there too.
    """
    if token is not None and len(token) < min_chars:
        raise TokenError(f"the API token must be at least {min_chars} characters")
    if bind not in LOOPBACK_BINDS and token is None:
        raise TokenError(
            f"binding to {bind} exposes the blind-spot map of every host: set an API token "
            "(DAREDEVIL_API_TOKEN, at least 32 random characters) or bind to 127.0.0.1"
        )
    return token


def _presented(request: Request) -> str:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return request.cookies.get(TOKEN_COOKIE, "")


def allowed_hosts_for(bind: str) -> tuple[str, ...]:
    """Host headers to accept when serving on ``bind``."""
    if bind in ("0.0.0.0", "::"):  # noqa: S104 - every interface: the proxy in front decides
        return ("*",)
    return tuple(dict.fromkeys((*LOCAL_HOSTS, bind)))


def create_app(
    settings: Settings,
    offline: Path | None = None,
    *,
    service: RadarService | None = None,
    static_dir: Path | None = None,
    allowed_hosts: Sequence[str] = LOCAL_HOSTS,
    token: str | None = None,
) -> FastAPI:
    svc = service or RadarService(settings, offline)
    app = FastAPI(
        title="Daredevil Radar",
        version=__version__,
        description="Read-only view of every host's senses, findings and cases.",
    )
    # A web page on another site can't reach this API through DNS rebinding: the Host header
    # must name this machine.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(allowed_hosts))

    if token is not None:
        expected = token.encode("utf-8")

        @app.middleware("http")
        async def bearer_auth(
            request: Request, call_next: Callable[[Request], Awaitable[Response]]
        ) -> Response:
            path = request.url.path
            if path.startswith("/api/") and path not in OPEN_PATHS:
                given = _presented(request).encode("utf-8")
                if not hmac.compare_digest(given, expected):
                    return JSONResponse(
                        {"detail": "missing or wrong API token"},
                        status_code=401,
                        headers={"WWW-Authenticate": "Bearer"},
                    )
            return await call_next(request)

        @app.get("/auth", include_in_schema=False)
        def auth(t: str = "") -> Response:
            """Browser sign-in: /auth?t=TOKEN sets an HttpOnly cookie, then opens the Radar."""
            if not hmac.compare_digest(t.encode("utf-8"), expected):
                return JSONResponse({"detail": "wrong API token"}, status_code=401)
            response = RedirectResponse("/", status_code=303)
            # The cookie carries the server's own token, never the request's text.
            response.set_cookie(
                TOKEN_COOKIE,
                token,
                httponly=True,
                samesite="strict",
                secure=False,
                max_age=12 * 3600,
            )
            return response

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/meta")
    def meta() -> dict[str, Any]:
        snap = svc.snapshot()
        return {
            "source": snap.source,
            "simulated": snap.simulated,
            "description": snap.description,
            "start": snap.start,
            "end": snap.end,
            "window_minutes": snap.window_minutes,
            "version": __version__,
        }

    @app.get("/api/hosts")
    def hosts() -> list[dict[str, Any]]:
        return [h.model_dump(mode="json") for h in svc.snapshot().hosts]

    @app.get("/api/frames")
    def frames() -> dict[str, Any]:
        snap = svc.snapshot()
        return {
            "frames": [f.model_dump(mode="json") for f in snap.frames],
            "marks": [m.model_dump(mode="json") for m in snap.marks],
        }

    @app.get("/api/findings")
    def findings() -> list[dict[str, Any]]:
        return [f.model_dump(mode="json") for f in svc.snapshot().findings]

    @app.get("/api/cases")
    def cases() -> list[dict[str, Any]]:
        return [c.model_dump(mode="json") for c in svc.snapshot().cases]

    @app.get("/api/cases/{case_id}")
    def case(case_id: str) -> dict[str, Any]:
        found = svc.snapshot().case(case_id)
        if found is None:
            raise HTTPException(status_code=404, detail=f"no case {case_id}")
        return found.model_dump(mode="json")

    @app.get("/api/verdict/{case_id}")
    def verdict(case_id: str) -> dict[str, Any]:
        try:
            return svc.verdict(case_id).model_dump(mode="json")
        except KeyError:
            raise HTTPException(status_code=404, detail=f"no case {case_id}") from None

    @app.get("/api/scorecard")
    def scorecard() -> dict[str, Any]:
        return load_scorecards(project_root() / "docs")

    web = static_dir if static_dir is not None else project_root() / "web" / "dist"
    if (web / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=web / "assets", check_dir=False), "assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str) -> FileResponse:
            candidate = (web / path).resolve()
            if path and candidate.is_file() and candidate.is_relative_to(web.resolve()):
                return FileResponse(candidate)
            return FileResponse(web / "index.html")

    return app
