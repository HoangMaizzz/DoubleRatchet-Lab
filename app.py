"""Vercel entrypoint for the Observatory FastAPI application."""

from pathlib import Path
import os
import sys

REPOSITORY_ROOT = Path(__file__).resolve().parent
# The deployment entrypoint defaults to hosted storage, independently of
# whether Vercel's optional system environment variables are exposed.
# Local production-shape runs explicitly opt into process-local storage.
os.environ.setdefault("APP_MODE", "public")
sys.path.insert(0, str(REPOSITORY_ROOT / "project2" / "src"))
sys.path.insert(0, str(REPOSITORY_ROOT / "demo-monitor"))

from backend.api import app  # noqa: E402
