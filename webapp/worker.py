"""Independent job worker for XNF CRAFTS.

One process can run one or many workers; each worker claims durable jobs from
``jobqueue`` (SQLite is the source of truth, Redis is an optional fast ready
set), starts an isolated :class:`runner.Runner` per job and tracks its lease,
cancellation and terminal state with fences ``(worker_id, attempts)``.

    python worker.py                      # one worker, capacity from env
    python worker.py --workers 4          # four worker instances
    python worker.py --capacity 2         # two concurrent jobs per worker

The Flask app starts an :class:`EmbeddedWorker` in-process by default so a
single Pterodactyl container ("python app.py") both serves the UI and plays
matches.  Set ``XNF_EMBEDDED_WORKER=0`` when running dedicated worker
processes instead.
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import sys
import threading
import time
import traceback
import uuid
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import jobqueue  # noqa: E402
import runner as runner_mod  # noqa: E402
from resilience import (configure_logging, env_float, env_int,  # noqa: E402
                        log_event)

WORKER_VERSION = jobqueue.WORKER_VERSION

# Every Worker in this process listens on the same wake callback.
_WAKE_LOCK = threading.Lock()
_WAKE_TARGETS: "set[Worker]" = set()


def _wake_all() -> None:
    with _WAKE_LOCK:
        targets = list(_WAKE_TARGETS)
    for target in targets:
        target.wake()


def _new_worker_id(prefix: str = "w") -> str:
    override = os.environ.get("XNF_WORKER_ID", "").strip()
    suffix = uuid.uuid4().hex[:6]
    host = socket.gethostname().split(".")[0][:20] or "host"
    return f"{prefix}-{host}-{os.getpid()}-{suffix}" if not override else f"{override}-{suffix}"


class _JobSlot:
    """Per-job state owned by one worker thread."""

    __slots__ = ("job", "job_id", "user_id", "attempt", "handle", "runner",
                 "done", "handled", "thread")

    def __init__(self, job: dict):
        self.job = job
        self.job_id = str(job["job_id"])
        self.user_id = int(job["user_id"])
        self.attempt = int(job.get("attempts") or 0)
        self.handle = None
        self.runner = None
        self.done = threading.Event()
        self.handled = False
        self.thread = None


class Worker:
    """Claims and runs jobs until :meth:`stop` is called."""

    def __init__(self, worker_id: str | None = None, capacity: int | None = None,
                 *, lease_seconds: float | None = None,
                 poll_interval: float | None = None,
                 drain_timeout: float | None = None):
        self.worker_id = worker_id or _new_worker_id()
        self.capacity = int(capacity or env_int("XNF_WORKER_CAPACITY", 2, 1, 256))
        self.lease_seconds = float(lease_seconds or jobqueue.WORKER_LEASE_SECONDS)
        self.poll_interval = float(poll_interval or jobqueue.POLL_INTERVAL)
        self.heartbeat_interval = float(jobqueue.HEARTBEAT_INTERVAL)
        self.cancel_poll = float(jobqueue.CANCEL_POLL_INTERVAL)
        self.reaper_interval = float(jobqueue.REAPER_INTERVAL)
        self.drain_timeout = float(
            drain_timeout or env_float("XNF_WORKER_DRAIN_TIMEOUT", 30.0, 1.0, 600.0))
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._draining = False
        self._jobs: "dict[str, _JobSlot]" = {}
        self._thread: threading.Thread | None = None
        self._hb_thread: threading.Thread | None = None
        self._proc_delta = 0
        self._fail_delta = 0
        self._last_reap = 0.0
        self.started_at: float | None = None
        self._started = False

    # ── lifecycle ───────────────────────────────────────────────
    def start(self) -> "Worker":
        with self._lock:
            if self._started:
                return self
            self._started = True
        try:
            jobqueue.ensure_schema()
        except Exception as exc:  # schema is also ensured by the app/CLI
            log_event("worker.schema_failed", level="warning",
                      worker=self.worker_id, error=str(exc)[:240])
        backend = jobqueue.get_redis().cached_backend()
        jobqueue.register_worker(self.worker_id, self.capacity, backend,
                                 WORKER_VERSION)
        jobqueue.set_wake_callback(_wake_all)
        with _WAKE_LOCK:
            _WAKE_TARGETS.add(self)
        self.started_at = time.time()
        try:
            jobqueue.resync_redis_queue()
        except Exception as exc:
            log_event("worker.redis_resync_failed", level="warning",
                      worker=self.worker_id, error=str(exc)[:240])
        self._thread = threading.Thread(
            target=self._main_loop, name=f"xnf-worker-{self.worker_id}",
            daemon=True)
        self._hb_thread = threading.Thread(
            target=self._heartbeat_loop, name=f"xnf-worker-hb-{self.worker_id}",
            daemon=True)
        self._thread.start()
        self._hb_thread.start()
        log_event("worker.started", worker=self.worker_id,
                  capacity=self.capacity, backend=jobqueue.get_redis().backend_name())
        return self

    def stop(self, drain: bool = True, timeout: float | None = None) -> dict:
        """Stop claiming, stop active runners and go offline.

        With ``drain=True`` runners stopped by this shutdown are requeued so
        jobs survive a deploy/restart.  ``drain=False`` is a force stop: the
        jobs are finalized as stopped.
        """
        self._draining = bool(drain)
        with self._lock:
            slots = list(self._jobs.values())
        for slot in slots:
            if slot.runner is not None:
                try:
                    slot.runner.request_stop()
                except Exception:
                    pass
        deadline = time.monotonic() + float(timeout or self.drain_timeout)
        while time.monotonic() < deadline:
            with self._lock:
                if not self._jobs:
                    break
            time.sleep(0.1)
        self._stop.set()
        self._wake.set()
        for thread in (self._thread, self._hb_thread):
            if thread is not None and thread.is_alive():
                thread.join(timeout=6.0)
        try:
            jobqueue.worker_mark_offline(self.worker_id)
        except Exception:
            pass
        with _WAKE_LOCK:
            _WAKE_TARGETS.discard(self)
        with self._lock:
            self._started = False
            left = len(self._jobs)
        log_event("worker.stopped", worker=self.worker_id, drained=bool(drain),
                  leftover_jobs=left)
        return {"drained": left == 0, "leftover_jobs": left}

    # ── main loop ──────────────────────────────────────────────
    def wake(self) -> None:
        self._wake.set()

    def _main_loop(self) -> None:
        while not self._stop.is_set():
            try:
                now = time.monotonic()
                if now - self._last_reap >= self.reaper_interval:
                    self._last_reap = now
                    try:
                        jobqueue.recover_orphaned_jobs()
                    except Exception as exc:
                        log_event("worker.reaper_failed", level="warning",
                                  worker=self.worker_id, error=str(exc)[:240])
                if not self._draining:
                    self._claim_until_full()
            except Exception as exc:
                log_event("worker.loop_error", level="error",
                          worker=self.worker_id, error=str(exc)[:300])
                time.sleep(0.5)
            self._wake.wait(timeout=self.poll_interval)
            self._wake.clear()

    def _claim_until_full(self) -> None:
        while not self._stop.is_set() and not self._draining:
            with self._lock:
                if len(self._jobs) >= self.capacity:
                    return
            job = jobqueue.claim_next_job(self.worker_id, self.lease_seconds)
            if job is None:
                return
            self._launch(job)

    def _launch(self, job: dict) -> None:
        slot = _JobSlot(job)
        slot.thread = threading.Thread(
            target=self._job_thread, args=(slot,),
            name=f"xnf-job-{slot.job_id[:8]}", daemon=True)
        with self._lock:
            self._jobs[slot.job_id] = slot
        log_event("worker.job_claimed", worker=self.worker_id,
                  job_id=slot.job_id, user_id=slot.user_id,
                  attempt=slot.attempt)
        slot.thread.start()

    # ── one job ────────────────────────────────────────────────
    def _job_thread(self, slot: _JobSlot) -> None:
        try:
            payload = jobqueue.load_payload(slot.job_id, slot.user_id)
            accounts = []
            for raw in payload.get("accounts") or []:
                try:
                    accounts.append({
                        "id": int(raw["id"]),
                        "uid": str(raw["uid"]),
                        "password": str(raw["password"]),
                        "status": "idle",
                        "fail_streak": 0,
                        "matches_joined": 0,
                    })
                except (KeyError, TypeError, ValueError):
                    continue
            if not accounts:
                raise jobqueue.PayloadError("Job payload has no usable accounts")
            like_api_url = str(payload.get("like_api_url") or "")

            manager = runner_mod.manager
            # Only a stale handle for THIS job (lease recovery) is stopped;
            # other jobs of the same admin keep running side by side.
            with manager._lock:
                same = [h for h in manager._runners.values()
                        if int(h.runner.user_id) == int(slot.user_id)
                        and getattr(h.runner, "job_id", None) == slot.job_id]
            existing = same[0] if same else None
            if existing is not None and existing.thread.is_alive():
                existing.runner.request_stop()
                existing.join(5.0)
                if existing.thread.is_alive():
                    raise RuntimeError("Previous session is still stopping")

            try:
                points_target = int(slot.job["points_target"] or 0)
            except (KeyError, IndexError, TypeError, ValueError):
                points_target = 0
            runner = runner_mod.Runner(
                int(slot.job["id"]), slot.user_id, accounts,
                str(slot.job["map_code"]), float(slot.job["match_time"]),
                float(slot.job["delay"]), int(slot.job["rounds"]),
                int(slot.job["concurrency"]), like_api_url=like_api_url,
                job_id=slot.job_id, points_target=points_target)
            handle = runner_mod.RunnerHandle(
                runner, on_finished=lambda h: self._on_finished(slot, h))
            slot.runner = runner
            slot.handle = handle
            manager.attach(handle)
            self._monitor(slot)
        except jobqueue.PayloadError as exc:
            if not slot.handled:
                slot.handled = True
                jobqueue.fail_job(slot.job_id, slot.user_id, self.worker_id,
                                  slot.attempt, str(exc), retryable=False)
        except Exception as exc:
            if not slot.handled:
                slot.handled = True
                jobqueue.fail_job(slot.job_id, slot.user_id, self.worker_id,
                                  slot.attempt, f"{type(exc).__name__}: {exc}",
                                  traceback=traceback.format_exc(),
                                  retryable=True)
        finally:
            slot.done.set()
            with self._lock:
                self._jobs.pop(slot.job_id, None)
            self._wake.set()

    def _monitor(self, slot: _JobSlot) -> None:
        """Keep the lease alive and react to cancellation until the runner ends."""
        handle = slot.handle
        runner = slot.runner
        last_hb = 0.0
        while handle.is_alive():
            if self._stop.is_set() or self._draining:
                runner.request_stop()
            try:
                state = jobqueue.poll_job_state(
                    slot.job_id, slot.user_id, self.worker_id, slot.attempt)
                if (state.get("terminal") or state.get("missing")
                        or not state.get("owned", True)):
                    runner.request_stop()
                elif state.get("cancel_requested"):
                    runner.request_stop()
            except Exception:
                pass
            if time.monotonic() - last_hb >= self.heartbeat_interval:
                last_hb = time.monotonic()
                try:
                    hb = jobqueue.heartbeat_job(
                        slot.job_id, slot.user_id, self.worker_id,
                        slot.attempt, self.lease_seconds)
                    if not hb.get("ok"):
                        runner.request_stop()
                except Exception:
                    pass
            handle.join(self.cancel_poll)
        slot.done.wait(2.0)

    def _on_finished(self, slot: _JobSlot, handle) -> None:
        """Terminal bookkeeping, run before the handle leaves the manager."""
        try:
            if slot.handled:
                return
            slot.handled = True
            runner = handle.runner
            if handle.error is not None:
                with self._lock:
                    self._fail_delta += 1
                err = handle.error
                jobqueue.fail_job(
                    slot.job_id, slot.user_id, self.worker_id, slot.attempt,
                    f"{type(err).__name__}: {err}",
                    traceback="".join(traceback.format_exception(
                        type(err), err, err.__traceback__)),
                    retryable=True)
            elif runner.stopped:
                row = jobqueue.get_job(slot.job_id, slot.user_id) or {}
                cancelled = bool(int(row.get("cancel_requested") or 0))
                if getattr(runner, "completed_by_points", False):
                    # Points target reached: this is a successful task end,
                    # not a user stop.
                    joined_ids = [int(a["id"]) for a in runner.accounts
                                  if a["uid"] in runner.joined_uids]
                    with self._lock:
                        self._proc_delta += 1
                    jobqueue.mark_terminal(
                        slot.job_id, slot.user_id, "completed",
                        worker_id=self.worker_id, attempt=slot.attempt,
                        joined=len(runner.joined_uids),
                        joined_account_ids=joined_ids,
                        likes_sent=int(getattr(runner, "likes_sent", 0)))
                elif self._draining and not cancelled:
                    jobqueue.release_runner_stopped(
                        slot.job_id, slot.user_id, self.worker_id,
                        slot.attempt, reason="Worker shutting down")
                else:
                    jobqueue.mark_terminal(
                        slot.job_id, slot.user_id, "stopped",
                        worker_id=self.worker_id, attempt=slot.attempt)
            else:
                joined_ids = [int(a["id"]) for a in runner.accounts
                              if a["uid"] in runner.joined_uids]
                with self._lock:
                    self._proc_delta += 1
                jobqueue.mark_terminal(
                    slot.job_id, slot.user_id, "completed",
                    worker_id=self.worker_id, attempt=slot.attempt,
                    joined=len(runner.joined_uids),
                    joined_account_ids=joined_ids,
                    likes_sent=int(getattr(runner, "likes_sent", 0)))
        except Exception as exc:
            log_event("worker.finish_failed", level="error",
                      worker=self.worker_id, job_id=slot.job_id,
                      error=str(exc)[:300])
        finally:
            slot.done.set()

    # ── heartbeat ─────────────────────────────────────────────
    def _heartbeat_loop(self) -> None:
        while not self._stop.is_set():
            try:
                with self._lock:
                    processed, failed = self._proc_delta, self._fail_delta
                    self._proc_delta = self._fail_delta = 0
                    active = len(self._jobs)
                    status = "draining" if self._draining else "online"
                try:
                    ok = jobqueue.worker_heartbeat(
                        self.worker_id, active_jobs=active, status=status,
                        jobs_processed_delta=processed,
                        jobs_failed_delta=failed, capacity=self.capacity,
                        backend=jobqueue.get_redis().cached_backend())
                except Exception:
                    ok = False
                if not ok:
                    with self._lock:
                        self._proc_delta += processed
                        self._fail_delta += failed
            except Exception as exc:
                log_event("worker.heartbeat_error", level="warning",
                          worker=self.worker_id, error=str(exc)[:240])
            self._stop.wait(self.heartbeat_interval)

    # ── introspection ─────────────────────────────────────────
    def status(self) -> dict:
        with self._lock:
            jobs = [{"job_id": s.job_id, "user_id": s.user_id,
                     "attempt": s.attempt,
                     "alive": bool(s.handle and s.handle.is_alive())}
                    for s in self._jobs.values()]
            return {
                "worker_id": self.worker_id,
                "capacity": self.capacity,
                "active_jobs": len(jobs),
                "draining": self._draining,
                "started_at": self.started_at,
                "jobs": jobs,
                "backend": jobqueue.get_redis().cached_backend(),
                "version": WORKER_VERSION,
            }


class EmbeddedWorker:
    """Supervises the in-process worker used by the Flask app."""

    def __init__(self):
        self._lock = threading.Lock()
        self._worker: Worker | None = None

    @property
    def disabled(self) -> bool:
        return os.environ.get("XNF_EMBEDDED_WORKER", "1").strip() == "0"

    def start(self, capacity: int | None = None) -> Worker | None:
        if self.disabled:
            return None
        with self._lock:
            if self._worker is not None:
                return self._worker
            worker = Worker(
                worker_id=_new_worker_id("embedded"),
                capacity=capacity or env_int("XNF_EMBEDDED_CAPACITY", 2, 1, 64))
            worker.start()
            self._worker = worker
            return worker

    def stop(self, drain: bool = True, timeout: float | None = None) -> dict:
        with self._lock:
            worker, self._worker = self._worker, None
        if worker is None:
            return {"drained": True, "leftover_jobs": 0}
        return worker.stop(drain=drain, timeout=timeout)

    def status(self) -> dict:
        with self._lock:
            worker = self._worker
        if worker is None:
            return {"running": False, "disabled": self.disabled}
        data = worker.status()
        data["running"] = True
        data["disabled"] = False
        return data


EMBEDDED = EmbeddedWorker()


def start_embedded_worker(capacity: int | None = None) -> Worker | None:
    return EMBEDDED.start(capacity)


def stop_embedded_worker(drain: bool = True) -> dict:
    return EMBEDDED.stop(drain=drain)


def embedded_worker_status() -> dict:
    return EMBEDDED.status()


# ── CLI ────────────────────────────────────────────────────────────────

def _raise_nofile(limit: int = 65536) -> None:
    """Raise the open-file limit so huge bot runs never hit socket limits."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
        if soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except Exception:
        pass


def main(argv=None) -> int:
    _raise_nofile()
    parser = argparse.ArgumentParser(description="XNF CRAFTS job worker")
    parser.add_argument("--workers", type=int,
                        default=env_int("XNF_WORKERS", 1, 1, 64),
                        help="number of worker instances in this process")
    parser.add_argument("--capacity", type=int, default=None,
                        help="concurrent jobs per worker (default XNF_WORKER_CAPACITY)")
    parser.add_argument("--drain-timeout", type=float, default=None,
                        help="seconds to wait for jobs during shutdown")
    parser.add_argument("--once", action="store_true",
                        help="exit after --run-for seconds (smoke tests)")
    parser.add_argument("--run-for", type=float, default=5.0)
    args = parser.parse_args(argv)

    configure_logging()
    stop_event = threading.Event()

    def _handle_signal(_signum, _frame):
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    workers = [Worker(capacity=args.capacity,
                      drain_timeout=args.drain_timeout).start()
               for _ in range(max(1, args.workers))]
    print(f"XNF worker(s) online: {', '.join(w.worker_id for w in workers)}")
    try:
        if args.once:
            stop_event.wait(max(0.1, args.run_for))
        else:
            while not stop_event.wait(0.5):
                pass
    except KeyboardInterrupt:
        pass
    finally:
        for worker in workers:
            worker.stop(drain=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
