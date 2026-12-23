"""Application entrypoint for the SchimudtACCESS administration service."""

from fastapi import FastAPI

app = FastAPI(title="SchimudtACCESS")


@app.get("/healthz")
def healthz() -> dict[str, str]:
    """Liveness probe. Must never expose sensitive information."""
    return {"status": "ok"}
