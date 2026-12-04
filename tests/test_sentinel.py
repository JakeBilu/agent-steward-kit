"""Unit tests for the cross-platform 0-token deterministic sentinel."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from agent_steward_kit import StewardConfig, sentinel  # noqa: E402
from agent_steward_kit.sentinel import (  # noqa: E402
    FileDeltaGate,
    ProcessLockGuard,
    SentinelRunner,
    SqliteQueryGate,
    render_schedule_config,
)


class TestProcessLockGuard(unittest.TestCase):
    def test_lock_blocks_active_pid_and_reclaims_dead_or_stale_pid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "sentinel.lock"
            alive_guard = ProcessLockGuard(
                lock_path, stale_seconds=600.0, pid_checker=lambda _pid: True
            )
            self.assertTrue(alive_guard.acquire(now_ts=1000.0))
            self.assertTrue(lock_path.is_file())

            # Concurrent lock with live PID must fail cleanly
            contender = ProcessLockGuard(
                lock_path, stale_seconds=600.0, pid_checker=lambda _pid: True
            )
            self.assertFalse(contender.acquire(now_ts=1010.0))

            # Release removes lockfile
            alive_guard.release()
            self.assertFalse(lock_path.exists())

            # Write dead PID lockfile -> must be auto-reclaimed
            lock_path.write_text(
                json.dumps({"pid": 999999, "created_at": 1000.0}), encoding="utf-8"
            )
            reclaimer = ProcessLockGuard(
                lock_path, stale_seconds=600.0, pid_checker=lambda pid: pid == os.getpid()
            )
            self.assertTrue(reclaimer.acquire(now_ts=1010.0))
            reclaimer.release()

            # Write live PID but past stale TTL -> must be auto-reclaimed
            lock_path.write_text(
                json.dumps({"pid": 12345, "created_at": 1000.0}), encoding="utf-8"
            )
            ttl_reclaimer = ProcessLockGuard(
                lock_path, stale_seconds=60.0, pid_checker=lambda _pid: True
            )
            self.assertTrue(ttl_reclaimer.acquire(now_ts=2000.0))
            ttl_reclaimer.release()


class TestSentinelGates(unittest.TestCase):
    def test_file_delta_gate_zero_token_idle_and_actionable_wake(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inbox = root / "inbox"
            inbox.mkdir()
            note = inbox / "events.jsonl"
            note.write_text("initial event payload " * 4 + "\n", encoding="utf-8")

            gate = FileDeltaGate([str(inbox / "*.jsonl")], min_delta_bytes=20)
            runner = SentinelRunner(
                gates=[gate],
                cursor_file=root / "cursor.json",
                lock_file=root / "sentinel.lock",
            )

            wake_calls: list[int] = []

            def fake_wake(triggered):
                wake_calls.append(len(triggered))
                return {"ok": True, "usage": {"total_tokens": 120}}

            # Run 1: new file triggers wake
            d1 = runner.run(on_wake=fake_wake)
            self.assertTrue(d1.should_wake)
            self.assertEqual(d1.triggered_gates, ["file_delta"])
            self.assertEqual(d1.tokens_used, 120)
            self.assertEqual(len(wake_calls), 1)

            # Run 2: unchanged file stays idle -> strictly 0 tokens, no wake
            d2 = runner.run(on_wake=fake_wake)
            self.assertFalse(d2.should_wake)
            self.assertEqual(d2.tokens_used, 0)
            self.assertEqual(len(wake_calls), 1)

            # Run 3: small change below min_delta_bytes stays idle (0 tokens)
            with note.open("a", encoding="utf-8") as f:
                f.write("tiny")
            d3 = runner.run(on_wake=fake_wake)
            self.assertFalse(d3.should_wake)
            self.assertEqual(d3.tokens_used, 0)
            self.assertEqual(len(wake_calls), 1)

            # Run 4: meaningful append above min_delta_bytes wakes agent
            with note.open("a", encoding="utf-8") as f:
                f.write("actionable delta payload " * 3 + "\n")
            d4 = runner.run(on_wake=fake_wake)
            self.assertTrue(d4.should_wake)
            self.assertEqual(len(wake_calls), 2)

            # Run 5: file rotation / truncation wakes agent cleanly
            note.write_text("rotated\n", encoding="utf-8")
            d5 = runner.run(on_wake=fake_wake)
            self.assertTrue(d5.should_wake)
            self.assertEqual(len(wake_calls), 3)

    def test_sqlite_query_gate_readonly_and_thresholds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "state.sqlite3"
            conn = sqlite3.connect(str(db_path))
            conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, status TEXT)")
            conn.execute("INSERT INTO tasks (status) VALUES ('done')")
            conn.commit()
            conn.close()

            gate = SqliteQueryGate(
                db_path,
                "SELECT COUNT(*) FROM tasks WHERE status = 'pending'",
                min_value=1,
            )
            runner = SentinelRunner(
                gates=[gate],
                cursor_file=root / "cursor.json",
                lock_file=root / "sentinel.lock",
            )

            # 0 pending -> idle (0 tokens)
            d_idle = runner.run()
            self.assertFalse(d_idle.should_wake)
            self.assertEqual(d_idle.tokens_used, 0)

            # Insert pending row -> triggers wake
            conn = sqlite3.connect(str(db_path))
            conn.execute("INSERT INTO tasks (status) VALUES ('pending')")
            conn.commit()
            conn.close()

            d_wake = runner.run()
            self.assertTrue(d_wake.should_wake)
            self.assertEqual(d_wake.gate_results[0]["details"]["value"], 1)

            # Mutating SQL must fail closed
            bad_gate = SqliteQueryGate(db_path, "DELETE FROM tasks")
            with self.assertRaises(ValueError):
                bad_gate.evaluate({})

    def test_runner_skips_cleanly_when_locked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_path = root / "sentinel.lock"
            lock_path.write_text(
                json.dumps({"pid": os.getpid(), "created_at": time.time()}),
                encoding="utf-8",
            )
            runner = SentinelRunner(
                gates=[],
                cursor_file=root / "cursor.json",
                lock_file=lock_path,
                pid_checker=lambda _pid: True,
            )
            decision = runner.run()
            self.assertTrue(decision.skipped_locked)
            self.assertFalse(decision.should_wake)
            self.assertEqual(decision.tokens_used, 0)

    def test_cross_platform_schedule_renderers_and_cli(self) -> None:
        cron_out = render_schedule_config("cron", "steward-sentinel --wake", interval_minutes=10)
        self.assertIn("*/10 * * * *", cron_out)

        systemd_out = render_schedule_config("systemd", "steward-sentinel --wake", interval_minutes=15)
        self.assertIn("OnUnitActiveSec=15m", systemd_out)
        self.assertIn("[Timer]", systemd_out)

        launchd_out = render_schedule_config("launchd", "steward-sentinel --wake", interval_minutes=5)
        self.assertIn("<integer>300</integer>", launchd_out)
        self.assertIn("ProgramArguments", launchd_out)

        schtasks_out = render_schedule_config("schtasks", "steward-sentinel --wake", interval_minutes=20)
        self.assertIn("schtasks /Create", schtasks_out)
        self.assertIn("/MO 20", schtasks_out)

        with self.assertRaises(ValueError):
            render_schedule_config("unknown-os")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sentinel.main(["--emit-schedule", "cron", "--interval-minutes", "12"])
        self.assertEqual(rc, 0)
        self.assertIn("*/12", buf.getvalue())

        # Verify build_runner_from_config dry-run works with empty state
        with tempfile.TemporaryDirectory() as tmp:
            cfg = StewardConfig(
                state_dir=str(Path(tmp) / "state"),
                sentinel_lock_file=str(Path(tmp) / "state" / "s.lock"),
                sentinel_cursor_file=str(Path(tmp) / "state" / "c.json"),
            )
            r = sentinel.build_runner_from_config(cfg)
            dec = r.run(dry_run=True)
            self.assertFalse(dec.should_wake)
            self.assertEqual(dec.tokens_used, 0)


if __name__ == "__main__":
    unittest.main()
