"""FastAPI application entry point for the Password Security microservice."""

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from api.routes import router

STATIC_DIR = Path(__file__).resolve().parent / "static"
NO_CACHE_HEADERS = {"Cache-Control": "no-store, no-cache, must-revalidate"}

app = FastAPI(
    title="Password Security Microservice API",
    description=(
        "RESTful security middleware providing password strength verification, "
        "CSPRNG password generation, Diceware passphrase generation, TOTP 2FA, "
        "and Have I Been Pwned k-anonymity breach analysis."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.include_router(router)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def serve_web_ui() -> FileResponse:
    """Serve the dark-themed web interface without browser caching."""
    return FileResponse(STATIC_DIR / "index.html", headers=NO_CACHE_HEADERS)


@app.get("/styles.css", include_in_schema=False)
def serve_styles() -> FileResponse:
    """Serve stylesheet with no-cache headers."""
    return FileResponse(STATIC_DIR / "styles.css", media_type="text/css", headers=NO_CACHE_HEADERS)


@app.get("/app.js", include_in_schema=False)
def serve_script() -> FileResponse:
    """Serve frontend JavaScript with no-cache headers."""
    return FileResponse(STATIC_DIR / "app.js", media_type="application/javascript", headers=NO_CACHE_HEADERS)
