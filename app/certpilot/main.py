"""Einstiegspunkt der Webanwendung.

Gestartet im Container über:  certpilot serve  (siehe cli.py)

Das Backend liefert unter /api nur JSON. Die Weboberfläche ist eine React-App
(Ordner frontend/), die beim Bau des Images übersetzt und hier als statische
Dateien ausgeliefert wird.
"""

import os
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from certpilot import __version__
from certpilot.api import (
    routes_assignments, routes_auth, routes_backups, routes_certificates, routes_instances, routes_system, routes_users,
)
from certpilot.api.deps import CSRF_HEADER, FieldErrors
from certpilot.core import status

# Sicherheits-Header für jede Antwort. Kein HSTS: Bei einem selbstsignierten
# Zertifikat würde der Browser sonst das Bestätigen der Warnung verweigern.
# 'unsafe-inline' nur für Styles: Die Bausteine der Oberfläche setzen style-Attribute.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
    "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def frontend_dir() -> Path | None:
    """Gebaute Oberfläche: im Container /opt/certpilot/frontend, sonst frontend/dist im Repository."""
    configured = os.environ.get("CERTPILOT_FRONTEND_DIR")
    candidates = [Path(configured)] if configured else [
        Path("/opt/certpilot/frontend"), Path(__file__).resolve().parents[2] / "frontend" / "dist"]
    return next((p for p in candidates if (p / "index.html").is_file()), None)


app = FastAPI(title="CertPilot", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def protect(request: Request, call_next):
    # CSRF-Schutz: Ändernde API-Aufrufe brauchen einen eigenen Header. Fremde Seiten können
    # ihn nur nach einer CORS-Vorabprüfung setzen, die nie erlaubt wird. Zusätzlich muss ein
    # mitgeschickter Origin zum eigenen Host passen.
    if request.method in UNSAFE_METHODS and request.url.path.startswith("/api/"):
        origin = request.headers.get("origin")
        if request.headers.get(CSRF_HEADER) != "1" or (origin and urlparse(origin).netloc != request.headers.get("host")):
            return JSONResponse({"detail": "Ungültige Anfrage (CSRF-Schutz)."}, status_code=403)
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    if request.url.path.startswith("/api/") or request.url.path == "/health":
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(FieldErrors)
def field_errors(request: Request, exc: FieldErrors):
    return JSONResponse({"detail": exc.message, "fields": exc.fields}, status_code=422)


for module in (routes_auth, routes_system, routes_certificates, routes_assignments, routes_users, routes_backups):
    app.include_router(module.router)
app.include_router(routes_instances.dns_router)
app.include_router(routes_instances.target_router)


@app.get("/health")
@app.get("/api/health")
def health():
    """Maschinenlesbarer Status für den Docker-Healthcheck (ohne Anmeldung).

    HTTP 200, wenn alle Prüfungen erfolgreich sind, sonst HTTP 503.
    """
    checks = status.run_default_checks()
    all_ok = all(c.ok for c in checks)
    return JSONResponse(
        status_code=200 if all_ok else 503,
        content={
            "status": "ok" if all_ok else "fehler",
            "version": __version__,
            "checks": [{"name": c.name, "ok": c.ok, "detail": c.detail} for c in checks],
        },
    )


@app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def api_not_found(path: str):
    return JSONResponse({"detail": "Nicht gefunden."}, status_code=404)


_dist = frontend_dir()
if _dist is not None:
    if (_dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=_dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        """Alle übrigen Pfade gehören der React-App (sie entscheidet selbst, was angezeigt wird)."""
        file = (_dist / path).resolve()
        if path and file.is_file() and _dist.resolve() in file.parents:
            return FileResponse(file)
        return FileResponse(_dist / "index.html", headers={"Cache-Control": "no-cache"})
else:

    @app.get("/", include_in_schema=False)
    def no_frontend():
        return JSONResponse({"detail": "Weboberfläche nicht gebaut (Ordner frontend/, siehe docs/architektur.md)."},
                            status_code=503)
