#!/usr/bin/env python3
"""XNF CRAFTS - single entry point.

Run:  python main.py
Works on Pterodactyl panels (reads SERVER_PORT) and on a normal VPS.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WEBAPP = ROOT / "webapp"
if not WEBAPP.exists():
    WEBAPP = ROOT / "XNF_CRAFTS" / "webapp"
sys.path.insert(0, str(WEBAPP))


def _ensure_deps() -> None:
    """Install requirements once if flask / requests / pycryptodome missing."""
    try:
        import flask  # noqa: F401
        import requests  # noqa: F401
        from Crypto.Cipher import AES  # noqa: F401
        return
    except ImportError:
        pass
    req = WEBAPP / "requirements.txt"
    print("Installing dependencies from", req, flush=True)
    subprocess.call([sys.executable, "-m", "pip", "install", "--user", "-r", str(req)])
    import site
    paths = site.getusersitepackages()
    if isinstance(paths, str):
        paths = [paths]
    for p in paths or []:
        if p not in sys.path:
            sys.path.append(p)


_ensure_deps()

from app import main as run_app  # noqa: E402

if __name__ == "__main__":
    run_app()
