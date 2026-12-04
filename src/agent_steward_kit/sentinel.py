"""Cross-platform 0-token deterministic sentinel for event-driven agent wakeups.

Runs deterministic file-delta checks, read-only SQLite state queries, consolidation
queue checks, and atomic process lock guards under Linux (crontab/systemd), macOS
(launchd), or Windows (Task Scheduler). Idle checks consume strictly 0 LLM tokens;
a coding agent or LLM provider is invoked only when an actionable delta exists.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import socket
import sqlite3
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import atomic_queue
from .atomic_queue import atomic_write_json
from .config import StewardConfig, load_config
from .providers import (
    HarnessAdapter,
    HarnessConfig,
    OpenAICompatibleClient,
    ProviderConfig,
)

_FORBIDDEN_SQL_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|ATTACH|DETACH|PRAGMA|VACUUM)\b",
    re.IGNORECASE,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_pid_alive(pid: int) -> bool:
    """Best-effort cross-platform PID liveness probe."""
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong(0)
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return int(exit_code.value) == STILL_ACTIVE
                return True
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False

    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


class ProcessLockGuard:
    """Cross-platform atomic PID lockfile preventing overlapping scheduled runs."""

    def __init__(
        self,
        lock_path: str | Path,
        *,
        stale_seconds: float = 1800.0,
        label: str = "steward-sentinel",
        pid_checker: Callable[[int], bool] | None = None,
    ) -> None:
        self.lock_path = Path(lock_path)
        self.stale_seconds = stale_seconds
        self.label = label
        self._pid_checker = pid_checker or is_pid_alive
        self._acquired = False

    def _read_lock_meta(self) -> dict[str, Any]:
        try:
            data = json.loads(self.lock_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
        return {}

    def _is_stale(self, now_ts: float) -> bool:
        if not self.lock_path.exists():
            return False
        meta = self._read_lock_meta()
        pid = int(meta.get("pid") or 0)
        created_at = float(meta.get("created_at") or 0.0)
        if created_at <= 0.0:
            try:
                created_at = self.lock_path.stat().st_mtime
            except OSError:
                return True
        if now_ts - created_at > self.stale_seconds:
            return True
        if pid > 0 and not self._pid_checker(pid):
            return True
        return False

    def acquire(self, *, now_ts: float | None = None) -> bool:
        """Atomically acquire the lockfile; reclaims stale locks from dead PIDs."""
        ts = now_ts if now_ts is not None else time.time()
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "pid": os.getpid(),
                "host": socket.gethostname(),
                "label": self.label,
                "created_at": ts,
                "created_utc": _utc_now(),
            },
            indent=2,
        )

        for _ in range(2):
            try:
                fd = os.open(
                    str(self.lock_path),
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                    0o600,
                )
                try:
                    os.write(fd, payload.encode("utf-8"))
                finally:
                    os.close(fd)
                self._acquired = True
                return True
            except FileExistsError:
                if self._is_stale(ts):
                    try:
                        self.lock_path.unlink()
                        continue
                    except OSError:
                        return False
                return False
        return False

    def release(self) -> None:
        """Release the lockfile if held by this guard instance."""
        if not self._acquired:
            return
        try:
            self.lock_path.unlink(missing_ok=True)
        finally:
            self._acquired = False

    def __enter__(self) -> bool:
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


@dataclass(slots=True)
class GateResult:
    """Deterministic result from a single 0-token pre-check gate."""

    gate_name: str
    gate_type: str
    triggered: bool
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    cursor_update: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate_name": self.gate_name,
            "gate_type": self.gate_type,
            "triggered": self.triggered,
            "summary": self.summary,
            "details": self.details,
        }


def _file_fingerprint(path: Path, hash_limit_bytes: int = 4 * 1024 * 1024) -> dict[str, Any]:
    st = path.stat()
    sha256: str | None = None
    if st.st_size <= hash_limit_bytes:
        h = hashlib.sha256()
        with path.open("rb") as fb:
            for chunk in iter(lambda: fb.read(65536), b""):
                h.update(chunk)
        sha256 = h.hexdigest()
    return {
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "sha256": sha256,
    }


def _expand_watch_targets(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    seen: set[str] = set()
    for raw in paths:
        expanded = os.path.expanduser(os.path.expandvars(str(raw)))
        if any(ch in expanded for ch in ("*", "?", "[")):
            matches = [Path(m) for m in sorted(glob.glob(expanded, recursive=True))]
        else:
            p = Path(expanded)
            if p.is_dir():
                matches = sorted(c for c in p.iterdir() if c.is_file())
            elif p.is_file():
                matches = [p]
            else:
                matches = []
        for cand in matches:
            if not cand.is_file():
                continue
            key = str(cand.resolve()).replace("\\", "/")
            if key not in seen:
                seen.add(key)
                found.append(cand)
    return found


class FileDeltaGate:
    """0-token gate checking file size/hash deltas against persistent cursors."""

    def __init__(
        self,
        watch_paths: list[str],
        *,
        name: str = "file_delta",
        min_delta_bytes: int = 1,
    ) -> None:
        self.name = name
        self.watch_paths = list(watch_paths)
        self.min_delta_bytes = max(0, int(min_delta_bytes))

    def evaluate(self, cursor_state: dict[str, Any]) -> GateResult:
        prev_files: dict[str, dict[str, Any]] = dict(cursor_state.get(self.name) or {})
        current_files: dict[str, dict[str, Any]] = {}
        changed: list[dict[str, Any]] = []

        for fpath in _expand_watch_targets(self.watch_paths):
            norm_key = str(fpath.resolve()).replace("\\", "/")
            fp = _file_fingerprint(fpath)
            current_files[norm_key] = fp
            old = prev_files.get(norm_key)

            if old is None:
                if fp["size"] >= self.min_delta_bytes:
                    changed.append(
                        {"path": norm_key, "reason": "new_file", "delta_bytes": fp["size"]}
                    )
                continue

            old_size = int(old.get("size") or 0)
            size_delta = abs(fp["size"] - old_size)
            hash_changed = (
                fp["sha256"] is not None
                and old.get("sha256") is not None
                and fp["sha256"] != old.get("sha256")
            )
            if fp["size"] < old_size:
                changed.append(
                    {"path": norm_key, "reason": "rotated_or_truncated", "delta_bytes": fp["size"]}
                )
            elif size_delta >= self.min_delta_bytes and (size_delta > 0 or hash_changed):
                changed.append(
                    {"path": norm_key, "reason": "size_delta", "delta_bytes": size_delta}
                )
            elif hash_changed and self.min_delta_bytes <= 1:
                changed.append(
                    {"path": norm_key, "reason": "content_hash_changed", "delta_bytes": size_delta}
                )

        triggered = bool(changed)
        summary = (
            f"{len(changed)} watched file(s) changed"
            if triggered
            else f"{len(current_files)} watched file(s) unchanged (0 tokens)"
        )
        return GateResult(
            gate_name=self.name,
            gate_type="file_delta",
            triggered=triggered,
            summary=summary,
            details={"watched_count": len(current_files), "changed": changed},
            cursor_update={self.name: current_files},
        )


class SqliteQueryGate:
    """0-token read-only SQLite state query gate."""

    def __init__(
        self,
        db_path: str | Path,
        query: str,
        *,
        name: str = "sqlite_state",
        min_value: int = 1,
        trigger_on_change_only: bool = False,
    ) -> None:
        self.name = name
        self.db_path = Path(db_path)
        self.query = query.strip()
        self.min_value = int(min_value)
        self.trigger_on_change_only = trigger_on_change_only

    def _validate_read_only_sql(self) -> None:
        if not self.query:
            raise ValueError("SQLite gate query must not be empty")
        if _FORBIDDEN_SQL_RE.search(self.query):
            raise ValueError(
                "SQLite gate refuses mutating SQL statements; provide a read-only SELECT query."
            )
        if not re.match(r"^(SELECT|WITH)\b", self.query, re.IGNORECASE):
            raise ValueError("SQLite gate query must start with SELECT or WITH.")

    def evaluate(self, cursor_state: dict[str, Any]) -> GateResult:
        self._validate_read_only_sql()
        if not self.db_path.is_file():
            return GateResult(
                gate_name=self.name,
                gate_type="sqlite_query",
                triggered=False,
                summary=f"SQLite DB not found: {self.db_path}",
                details={"db_exists": False},
            )

        uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        try:
            rows = conn.execute(self.query).fetchall()
        finally:
            conn.close()

        scalar_val: float | int = 0
        if rows and rows[0] and isinstance(rows[0][0], (int, float)):
            scalar_val = rows[0][0]
        else:
            scalar_val = len(rows)

        digest = hashlib.sha256(
            json.dumps(rows, default=str, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        prev = cursor_state.get(self.name) or {}
        prev_digest = prev.get("digest")

        if self.trigger_on_change_only:
            triggered = (prev_digest != digest) and (scalar_val >= self.min_value)
        else:
            triggered = scalar_val >= self.min_value

        summary = (
            f"SQLite gate matched value={scalar_val} (>= {self.min_value})"
            if triggered
            else f"SQLite gate idle value={scalar_val} (< {self.min_value})"
        )
        return GateResult(
            gate_name=self.name,
            gate_type="sqlite_query",
            triggered=triggered,
            summary=summary,
            details={
                "db_exists": True,
                "value": scalar_val,
                "row_count": len(rows),
                "min_value": self.min_value,
                "digest": digest,
            },
            cursor_update={self.name: {"value": scalar_val, "digest": digest}},
        )


class QueuePendingGate:
    """0-token gate checking pending deltas in the atomic consolidation queue."""

    def __init__(self, config: StewardConfig, *, name: str = "dream_queue") -> None:
        self.name = name
        self.config = config

    def evaluate(self, _cursor_state: dict[str, Any]) -> GateResult:
        pending = atomic_queue.list_pending(max_chars=1200, config=self.config)
        count = int(pending.get("pending_count") or 0)
        triggered = count > 0
        return GateResult(
            gate_name=self.name,
            gate_type="dream_queue",
            triggered=triggered,
            summary=(
                f"{count} pending conversation delta(s) ready"
                if triggered
                else "0 pending conversation deltas (0 tokens)"
            ),
            details={
                "pending_count": count,
                "conversation_ids": [it["conversationId"] for it in pending.get("items", [])],
            },
        )


@dataclass(slots=True)
class SentinelDecision:
    """Structured receipt from a sentinel evaluation cycle."""

    should_wake: bool
    skipped_locked: bool
    tokens_used: int
    checked_at: str
    triggered_gates: list[str]
    gate_results: list[dict[str, Any]]
    wake_result: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "should_wake": self.should_wake,
            "skipped_locked": self.skipped_locked,
            "tokens_used": self.tokens_used,
            "checked_at": self.checked_at,
            "triggered_gates": self.triggered_gates,
            "gate_results": self.gate_results,
            "wake_result": self.wake_result,
        }


class SentinelRunner:
    """Coordinates lock guard, deterministic 0-token gates, cursor state, and wakeups."""

    def __init__(
        self,
        *,
        gates: list[Any],
        cursor_file: str | Path,
        lock_file: str | Path,
        stale_lock_seconds: float = 1800.0,
        pid_checker: Callable[[int], bool] | None = None,
    ) -> None:
        self.gates = list(gates)
        self.cursor_file = Path(cursor_file)
        self.lock = ProcessLockGuard(
            lock_file,
            stale_seconds=stale_lock_seconds,
            pid_checker=pid_checker,
        )

    def _load_cursor(self) -> dict[str, Any]:
        if not self.cursor_file.is_file():
            return {"version": 1, "gates": {}}
        try:
            data = json.loads(self.cursor_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("gates"), dict):
                return data
        except Exception:
            pass
        return {"version": 1, "gates": {}}

    def run(
        self,
        *,
        on_wake: Callable[[list[GateResult]], dict[str, Any]] | None = None,
        dry_run: bool = False,
        commit_cursor: bool = True,
        now_ts: float | None = None,
    ) -> SentinelDecision:
        """Evaluate all deterministic gates under lock; wake agent only on actionable delta."""
        if not self.lock.acquire(now_ts=now_ts):
            return SentinelDecision(
                should_wake=False,
                skipped_locked=True,
                tokens_used=0,
                checked_at=_utc_now(),
                triggered_gates=[],
                gate_results=[],
                wake_result=None,
            )

        try:
            cursor_doc = self._load_cursor()
            gate_cursors: dict[str, Any] = dict(cursor_doc.get("gates") or {})
            results: list[GateResult] = []
            triggered: list[GateResult] = []

            for gate in self.gates:
                res: GateResult = gate.evaluate(gate_cursors)
                results.append(res)
                if res.cursor_update:
                    gate_cursors.update(res.cursor_update)
                if res.triggered:
                    triggered.append(res)

            should_wake = bool(triggered)
            wake_result: dict[str, Any] | None = None
            tokens_used = 0

            if should_wake and on_wake is not None and not dry_run:
                wake_result = on_wake(triggered)
                usage = (wake_result or {}).get("usage")
                if isinstance(usage, dict):
                    tokens_used = int(usage.get("total_tokens") or 0)

            if commit_cursor and not dry_run:
                cursor_doc["gates"] = gate_cursors
                cursor_doc["updated_at"] = _utc_now()
                atomic_write_json(self.cursor_file, cursor_doc)

            return SentinelDecision(
                should_wake=should_wake,
                skipped_locked=False,
                tokens_used=tokens_used,
                checked_at=_utc_now(),
                triggered_gates=[g.gate_name for g in triggered],
                gate_results=[g.to_dict() for g in results],
                wake_result=wake_result,
            )
        finally:
            self.lock.release()


def render_schedule_config(
    target: str,
    command: str = "steward-sentinel --config steward.toml --wake",
    *,
    interval_minutes: int = 15,
    job_name: str = "agent-steward-sentinel",
    working_dir: str | None = None,
) -> str:
    """Render a cross-platform native scheduler config (cron, systemd, launchd, schtasks)."""
    mins = max(1, int(interval_minutes))
    t = target.strip().lower()
    cwd = working_dir or str(Path.cwd())

    if t == "cron":
        step = f"*/{mins}" if mins < 60 else "0"
        hour = "*" if mins < 60 else f"*/{max(1, mins // 60)}"
        return f"{step} {hour} * * * cd {cwd} && {command}\n"

    if t == "systemd":
        return (
            f"# Save as ~/.config/systemd/user/{job_name}.service\n"
            f"[Unit]\n"
            f"Description=Agent Steward 0-Token Deterministic Sentinel\n\n"
            f"[Service]\n"
            f"Type=oneshot\n"
            f"WorkingDirectory={cwd}\n"
            f"ExecStart={command}\n\n"
            f"# Save as ~/.config/systemd/user/{job_name}.timer\n"
            f"[Unit]\n"
            f"Description=Run {job_name} every {mins} minutes\n\n"
            f"[Timer]\n"
            f"OnBootSec=2m\n"
            f"OnUnitActiveSec={mins}m\n"
            f"Persistent=true\n\n"
            f"[Install]\n"
            f"WantedBy=timers.target\n"
        )

    if t == "launchd":
        argv = command.split()
        args_xml = "\n".join(f"    <string>{part}</string>" for part in argv)
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0">\n'
            "<dict>\n"
            f"  <key>Label</key>\n  <string>dev.steward.{job_name}</string>\n"
            "  <key>ProgramArguments</key>\n  <array>\n"
            f"{args_xml}\n"
            "  </array>\n"
            f"  <key>WorkingDirectory</key>\n  <string>{cwd}</string>\n"
            f"  <key>StartInterval</key>\n  <integer>{mins * 60}</integer>\n"
            "  <key>RunAtLoad</key>\n  <true/>\n"
            "</dict>\n"
            "</plist>\n"
        )

    if t == "schtasks":
        return (
            f'schtasks /Create /F /SC MINUTE /MO {mins} /TN "{job_name}" '
            f'/TR "{command}"\n'
        )

    raise ValueError(
        f"Unsupported scheduler target {target!r}. Choose one of: cron, systemd, launchd, schtasks."
    )


def build_runner_from_config(
    config: StewardConfig,
    *,
    include_queue_gate: bool = True,
) -> SentinelRunner:
    """Construct a SentinelRunner from StewardConfig settings."""
    gates: list[Any] = []
    if config.sentinel_watch_paths:
        gates.append(
            FileDeltaGate(
                config.sentinel_watch_paths,
                min_delta_bytes=config.sentinel_min_delta_bytes,
            )
        )
    if config.sentinel_sqlite_db and config.sentinel_sqlite_query:
        gates.append(
            SqliteQueryGate(
                config.sentinel_sqlite_db,
                config.sentinel_sqlite_query,
                min_value=config.sentinel_sqlite_min_value,
            )
        )
    if include_queue_gate:
        gates.append(QueuePendingGate(config))

    return SentinelRunner(
        gates=gates,
        cursor_file=config.sentinel_cursor_file,
        lock_file=config.sentinel_lock_file,
        stale_lock_seconds=config.sentinel_stale_lock_seconds,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cross-platform 0-token deterministic sentinel runner"
    )
    parser.add_argument("--config", help="Path to steward.toml")
    parser.add_argument("--dry-run", action="store_true", help="Evaluate gates without mutating cursors or waking")
    parser.add_argument("--wake", action="store_true", help="Invoke configured harness/provider if any gate triggers")
    parser.add_argument(
        "--wake-mode",
        choices=["harness", "api"],
        default="harness",
        help="Wake via CLI harness (grok-build/codex/claude) or OpenAI-compatible HTTP API (xAI Grok)",
    )
    parser.add_argument(
        "--wake-prompt",
        default="Process pending steward deltas and report a concise summary.",
        help="Prompt prefix passed when waking agent",
    )
    parser.add_argument(
        "--emit-schedule",
        choices=["cron", "systemd", "launchd", "schtasks"],
        help="Print native OS scheduler configuration and exit",
    )
    parser.add_argument("--interval-minutes", type=int, default=15)
    parser.add_argument("--no-queue-gate", action="store_true", help="Disable default dream_queue gate")
    args = parser.parse_args(argv)

    if args.emit_schedule:
        cmd = "steward-sentinel --wake"
        if args.config:
            cmd = f"steward-sentinel --config {args.config} --wake"
        sys.stdout.write(
            render_schedule_config(
                args.emit_schedule,
                command=cmd,
                interval_minutes=args.interval_minutes,
            )
        )
        return 0

    cfg = load_config(args.config)
    runner = build_runner_from_config(cfg, include_queue_gate=not args.no_queue_gate)

    def _wake_callback(triggered: list[GateResult]) -> dict[str, Any]:
        delta_summary = "; ".join(f"{g.gate_name}: {g.summary}" for g in triggered)
        full_prompt = f"{args.wake_prompt}\nTriggered gates: {delta_summary}"
        if args.wake_mode == "api":
            client = OpenAICompatibleClient(ProviderConfig.from_steward_config(cfg))
            resp = client.complete([{"role": "user", "content": full_prompt}])
            return {
                "mode": "api",
                "provider": resp.provider,
                "model": resp.model,
                "content": resp.content,
                "usage": resp.usage,
            }
        adapter = HarnessAdapter(HarnessConfig.from_steward_config(cfg))
        res = adapter.run(full_prompt, dry_run=False)
        return {"mode": "harness", **res.to_dict()}

    decision = runner.run(
        on_wake=_wake_callback if args.wake else None,
        dry_run=args.dry_run,
        commit_cursor=not args.dry_run,
    )
    print(json.dumps(decision.to_dict(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
