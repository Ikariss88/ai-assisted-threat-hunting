"""Configuration loader for Gemini API and Splunk Enterprise REST access."""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
OUTPUT_DIR = PROJECT_ROOT / "output"
VISUALIZATIONS_DIR = PROJECT_ROOT / "visualizations"

load_dotenv(PROJECT_ROOT / ".env")

LLM_CONFIG: dict[str, object] = {
    "provider": "gemini",
    "api_key": os.getenv("GEMINI_API_KEY", ""),
    "model": os.getenv("GEMINI_MODEL", "gemini-3.5-flash"),
    "temperature": 0.1,
    "max_output_tokens": 4096,
}

SPLUNK_CONFIG: dict[str, object] = {
    "host": os.getenv("SPLUNK_HOST", "192.168.56.102"),
    "port": int(os.getenv("SPLUNK_PORT", "8089")),
    "username": os.getenv("SPLUNK_USER", "admin"),
    "password": os.getenv("SPLUNK_PASS", ""),
    "scheme": "https",
}
