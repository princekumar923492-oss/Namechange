"""Resilience + observability helpers shared by web and worker processes.

* :class:`CircuitBreaker` - bounded failure tracking with exponential open
  windows and half-open probes.
* Structured JSON logs - written to ``instance/logs/xnf.jsonl`` (rotating) and
  optionally stderr, without leaking credentials.
* Safe external URL validation (blocks localhost/private targets).

No third-party dependencies are required.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import logging.handlers
import os
import re
import socket
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "instance" / "logs"

_LOGGER_LOCK = threading.Lock()
_LOGGER_READY = False
_LOGGER = logging.getLogger("xnf.structured")
_LOGGER.setLevel(logging.INFO)
_LOGGER.propagate = False


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created))
                  + f".{int(record.msecs):03d}Z",
            "level": record.levelname.lower(),
            "logger": record.name,
            "event": getattr(record, "event", None) or record.getMessage(),
        }
        extra = getattr(record, "fields", None)
        if isinstance(extra, dict):
            for key, value in extra.items():
                if key not in payload:
                    payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)[-4000:]
        try:
            return json.dumps(payload, ensure_ascii=False, default=str)
        except Exception:
            return json.dumps({"ts": payload["ts"], "level": payload["level"],
                               "event": str(payload.get("event"))})


def configure_logging(force_stderr: bool | None = None) -> None:
    """Attach handlers once per process."""
    global _LOGGER_READY
    with _LOGGER_LOCK:
        if _LOGGER_READY:
            return
        fmt = JsonFormatter()
        try:
            log_dir = Path(os.environ.get("XNF_LOG_DIR") or LOG_DIR)
            log_dir.mkdir(parents=True, exist_ok=True)
            handler = logging.handlers.RotatingFileHandler(
                log_dir / "xnf.jsonl", maxBytes=5 * 1024 * 1024,
                backupCount=3, encoding="utf-8")
            handler.setFormatter(fmt)
            _LOGGER.addHandler(handler)
        except Exception:
            pass
        if force_stderr is None:
            force_stderr = os.environ.get("XNF_LOG_STDERR", "1") != "0"
        if force_stderr:
            stream = logging.StreamHandler(sys.stderr)
            stream.setFormatter(fmt)
            _LOGGER.addHandler(stream)
        _LOGGER_READY = True


def log_event(event: str, level: str = "info", **fields) -> None:
    """Write one structured event.  Values should never include passwords."""
    configure_logging()
    lvl = getattr(logging, str(level).upper(), logging.INFO)
    # Never allow secret-ish field names into structured logs.
    safe_fields = {}
    for key, value in fields.items():
        low = key.lower()
        if any(word in low for word in ("password", "passwd", "secret", "token",
                                        "authorization", "cookie")):
            value = "[redacted]"
        if isinstance(value, str) and len(value) > 1000:
            value = value[:1000] + "..."
        safe_fields[key] = value
    try:
        _LOGGER.log(lvl, event, extra={"event": event, "fields": safe_fields})
    except Exception:
        pass


class CircuitBreaker:
    """Thread-safe circuit breaker with bounded exponential recovery."""

    def __init__(self, name: str, failure_threshold: int = 5,
                 base_timeout: float = 15.0, max_timeout: float = 300.0,
                 success_threshold: int = 2):
        self.name = name
        self.failure_threshold = max(1, int(failure_threshold))
        self.base_timeout = max(0.1, float(base_timeout))
        self.max_timeout = max(self.base_timeout, float(max_timeout))
        self.success_threshold = max(1, int(success_threshold))
        self._lock = threading.Lock()
        self.state = "closed"          # closed | open | half_open
        self.failures = 0              # consecutive failures
        self.open_count = 0
        self.opened_until = 0.0
        self.last_error = ""
        self._half_success = 0

    def retry_after(self) -> float:
        """Seconds callers must wait before a call is allowed (0 = allowed)."""
        now = time.monotonic()
        with self._lock:
            if self.state == "open":
                if now >= self.opened_until:
                    self.state = "half_open"
                    self._half_success = 0
                    return 0.0
                return max(0.0, self.opened_until - now)
            return 0.0

    def allow(self) -> bool:
        return self.retry_after() <= 0.0

    def record_success(self) -> None:
        with self._lock:
            if self.state == "half_open":
                self._half_success += 1
                if self._half_success >= self.success_threshold:
                    self.state = "closed"
                    self.failures = 0
                    self.open_count = 0
                    self.last_error = ""
            else:
                self.state = "closed"
                self.failures = 0
                self.open_count = 0

    def record_failure(self, error: str = "") -> None:
        now = time.monotonic()
        with self._lock:
            self.failures += 1
            self.last_error = (error or "")[:300]
            should_open = (self.failures >= self.failure_threshold
                           or self.state == "half_open")
            if should_open:
                self.open_count += 1
                timeout = min(self.max_timeout,
                              self.base_timeout * (2 ** min(self.open_count - 1, 8)))
                self.opened_until = now + timeout
                self.state = "open"
                self._half_success = 0
                log_event("circuit.open", level="warning", circuit=self.name,
                          failures=self.failures, retry_in=round(timeout, 2),
                          error=self.last_error)

    def snapshot(self) -> dict:
        now = time.monotonic()
        with self._lock:
            wait = 0.0
            if self.state == "open":
                wait = max(0.0, self.opened_until - now)
            return {
                "name": self.name,
                "state": self.state,
                "failures": self.failures,
                "open_count": self.open_count,
                "retry_after": round(wait, 2),
                "last_error": self.last_error,
            }

    def reset(self) -> None:
        with self._lock:
            self.state = "closed"
            self.failures = 0
            self.open_count = 0
            self.opened_until = 0.0
            self.last_error = ""
            self._half_success = 0


# Shared in-process breakers.  Each worker process has its own copy; that is
# intentional (no extra network hop on the hot path) and the state is exposed
# in worker health so operators can see when the upstream is throttling.
LOGIN_CIRCUIT = CircuitBreaker("garena_login", failure_threshold=25,
                              base_timeout=5.0, max_timeout=30.0)
PROXY_SOURCE_CIRCUIT = CircuitBreaker("proxy_source_fetch", failure_threshold=3,
                                      base_timeout=60.0, max_timeout=900.0)


# ── URL safety ──────────────────────────────────────────────────────────
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")


def _literal_ip(host: str):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def is_public_hostname(host: str) -> bool:
    """True if host looks like a public hostname or public IP literal."""
    host = (host or "").strip().rstrip(".").lower()
    if not host or len(host) > 253:
        return False
    if host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return False
    ip = _literal_ip(host)
    if ip is not None:
        return bool(ip.is_global)
    labels = host.split(".")
    if len(labels) < 2:
        return False
    if not all(_HOST_LABEL_RE.match(label) for label in labels):
        return False
    # Reject numeric-only TLD tricks (e.g. 127.1).
    if labels[-1].isdigit():
        return False
    return True


def validate_external_url(raw: str, *, max_length: int = 500,
                          allow_http: bool = True,
                          require_path: bool = True) -> str:
    """Validate an admin-configured external API URL.

    Returns the cleaned URL or raises ValueError.  Blocks localhost, private
    and link-local destinations to prevent SSRF through the like API setting.
    ``require_path=False`` accepts a bare base URL (scheme://host) and every
    path is normalized (duplicate slashes collapsed).
    """
    value = (raw or "").strip()
    if not value:
        return ""
    if len(value) > max_length:
        raise ValueError("URL is too long.")
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise ValueError("URL contains invalid characters.")
    parts = urlsplit(value)
    schemes = ("https",) if not allow_http else ("http", "https")
    if parts.scheme.lower() not in schemes:
        raise ValueError("URL must start with http:// or https://.")
    if parts.username or parts.password:
        raise ValueError("URL must not contain embedded credentials.")
    host = (parts.hostname or "").strip()
    if not host or not is_public_hostname(host):
        raise ValueError("URL host must be a public hostname (localhost/private IPs are blocked).")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("URL has an invalid port.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("URL has an invalid port.")
    if not parts.path or parts.path == "/":
        path = re.sub(r"/{2,}", "/", parts.path or "")
        if require_path:
            raise ValueError("URL must include an API path.")
    else:
        path = re.sub(r"/{2,}", "/", parts.path)
    value = urlunsplit((parts.scheme.lower(), parts.netloc, path,
                        parts.query, parts.fragment))
    # Best-effort DNS check: reject names resolving only to private addresses.
    try:
        infos = socket.getaddrinfo(host, port or (443 if parts.scheme == "https" else 80),
                                   type=socket.SOCK_STREAM)
    except OSError:
        infos = []
    for info in infos[:8]:
        addr = info[4][0]
        ip = _literal_ip(addr)
        if ip is not None and not ip.is_global:
            raise ValueError("URL resolves to a private or local address.")
    return value


def env_int(name: str, default: int, lo: int | None = None,
            hi: int | None = None) -> int:
    try:
        value = int(float(os.environ.get(name, default)))
    except (TypeError, ValueError):
        value = int(default)
    if lo is not None:
        value = max(lo, value)
    if hi is not None:
        value = min(hi, value)
    return value


def env_float(name: str, default: float, lo: float | None = None,
              hi: float | None = None) -> float:
    try:
        value = float(os.environ.get(name, default))
    except (TypeError, ValueError):
        value = float(default)
    if lo is not None:
        value = max(lo, value)
    if hi is not None:
        value = min(hi, value)
    return value
