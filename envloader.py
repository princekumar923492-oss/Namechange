"""Zero-dependency .env loader.

Usage (at startup, before anything reads os.environ):

    from envloader import load_env
    load_env(".env", "../.env")

Rules:
* real environment variables always win (nothing is overwritten)
* blank lines and lines starting with # are ignored
* KEY=VALUE, optional single/double quotes around the value
"""
from __future__ import annotations

import os
from pathlib import Path


def parse_env_text(text: str) -> dict:
    out = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key:
            out[key] = value
    return out


def load_env(*paths) -> list:
    """Load KEY=VALUE pairs from the given files. Returns loaded paths."""
    loaded = []
    for raw in paths or ():
        if not raw:
            continue
        path = Path(raw)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for key, value in parse_env_text(text).items():
            if key not in os.environ:
                os.environ[key] = value
        loaded.append(str(path))
    return loaded
