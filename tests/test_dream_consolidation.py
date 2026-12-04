"""Unit tests for cross-platform dream consolidation cursors, 3-layer guards, SQLite & Markdown."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from agent_steward_kit import StewardConfig, atomic_queue  # noqa: E402


class TestDreamConsolidation(unittest.TestCase):
    def test_three_layer_anti_recursion_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tag = "[STEWARD_CONSOLIDATION_SESSION]"

            # Layer 1: Payload tag
            normal_file = root / "normal.jsonl"
            normal_file.write_text(
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "hi"}) + "\n",
                encoding="utf-8",
            )
            g1 = atomic_queue.check_recursion_guard(
                normal_file, last_user=f"{tag} run", session_tags=[tag]
            )
            self.assertTrue(g1["is_dream"])
            self.assertEqual(g1["blocked_layer"], "layer1_payload")

            # Layer 2: Head binary scan
            head_file = root / "head.jsonl"
            head_file.write_text(
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"hello {tag}"})
                + "\n",
                encoding="utf-8",
            )
            g2 = atomic_queue.check_recursion_guard(
                head_file, last_user="clean", session_tags=[tag], head_scan_bytes=4096
            )
            self.assertTrue(g2["is_dream"])
            self.assertEqual(g2["blocked_layer"], "layer2_head_bytes")

            # Layer 3: Structured JSONL record beyond small head_scan_bytes & metadata flag
            deep_file = root / "deep.jsonl"
            records = [
                {"type": "SYSTEM", "content": "x" * 200},
                {
                    "type": "USER_INPUT",
                    "source": "USER_EXPLICIT",
                    "content": "regular text",
                    "metadata": {"origin": "steward_dream"},
                },
            ]
            deep_file.write_text(
                "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
            )
            g3 = atomic_queue.check_recursion_guard(
                deep_file, last_user="clean", session_tags=[tag], head_scan_bytes=64
            )
            self.assertTrue(g3["is_dream"])
            self.assertEqual(g3["blocked_layer"], "layer3_metadata")

    def test_byte_offset_incremental_cursor_truncation_and_portable_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            transcript = root / "session.jsonl"
            fake_xai = "xai" + "-dream00000000000000000"
            batch1 = [
                {
                    "type": "USER_INPUT",
                    "source": "USER_EXPLICIT",
                    "content": f"<USER_REQUEST>Phase one design with {fake_xai}</USER_REQUEST>",
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "source": "MODEL",
                    "content": "Completed phase one architecture notes " + ("a" * 220),
                },
            ]
            transcript.write_text(
                "\n".join(json.dumps(r) for r in batch1) + "\n", encoding="utf-8"
            )

            db_path = root / "state" / "dream.sqlite3"
            md_path = root / "digests" / "nightly.md"
            cfg = StewardConfig(
                state_dir=str(root / "state"),
                queue_sqlite_path=str(db_path),
                min_delta_bytes=64,
            )

            self.assertTrue(
                atomic_queue.enqueue_payload(
                    {
                        "conversationId": "conv-offset-1",
                        "transcriptPath": str(transcript),
                        "lastUserInput": "Phase one",
                        "terminationReason": "NO_TOOL_CALL",
                    },
                    config=cfg,
                )
            )
            pending1 = atomic_queue.list_pending(config=cfg)
            self.assertEqual(pending1["pending_count"], 1)
            item1 = pending1["items"][0]
            self.assertEqual(item1["fromOffset"], 0)
            self.assertGreater(item1["toOffset"], 0)
            self.assertIn("Phase one design", item1["digest"])
            self.assertNotIn("dream00000000000000000", item1["digest"])

            # Export portable Markdown + SQLite bundle
            bundle = atomic_queue.export_consolidation_bundle(
                markdown_path=md_path, sqlite_path=db_path, config=cfg
            )
            self.assertTrue(bundle["ok"])
            self.assertTrue(md_path.is_file())
            self.assertTrue(db_path.is_file())
            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("conv-offset-1", md_text)
            self.assertNotIn("dream00000000000000000", md_text)

            # Mark done -> advances processedOffset & syncs SQLite history
            done1 = atomic_queue.mark_done(
                "conv-offset-1", notes="daily/2026-12-05.md", skills="sentinel", config=cfg
            )
            self.assertTrue(done1["ok"])
            first_end_offset = done1["toOffset"]
            self.assertGreater(first_end_offset, 0)

            # Append batch 2 -> incremental byte-offset read must exclude batch 1
            batch2 = [
                {
                    "type": "USER_INPUT",
                    "source": "USER_EXPLICIT",
                    "content": "<USER_REQUEST>Phase two follow-up delta</USER_REQUEST>",
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "source": "MODEL",
                    "content": "Shipped phase two incremental cursor " + ("b" * 200),
                },
            ]
            with transcript.open("a", encoding="utf-8") as f:
                f.write("\n".join(json.dumps(r) for r in batch2) + "\n")

            self.assertTrue(
                atomic_queue.enqueue_payload(
                    {
                        "conversationId": "conv-offset-1",
                        "transcriptPath": str(transcript),
                        "lastUserInput": "Phase two",
                        "terminationReason": "NO_TOOL_CALL",
                    },
                    config=cfg,
                )
            )
            pending2 = atomic_queue.list_pending(config=cfg)
            self.assertEqual(pending2["pending_count"], 1)
            item2 = pending2["items"][0]
            self.assertEqual(item2["fromOffset"], first_end_offset)
            self.assertGreater(item2["toOffset"], first_end_offset)
            self.assertIn("Phase two follow-up delta", item2["digest"])
            self.assertNotIn("Phase one design", item2["digest"])

            # Verify SQLite tables are populated cleanly
            atomic_queue.sync_queue_to_sqlite(cfg, db_path=db_path)
            conn = sqlite3.connect(str(db_path))
            try:
                conv_rows = conn.execute(
                    "SELECT conversation_id, status, processed_offset FROM conversations"
                ).fetchall()
                hist_rows = conn.execute(
                    "SELECT conversation_id, to_offset FROM dream_history"
                ).fetchall()
            finally:
                conn.close()
            self.assertEqual(len(conv_rows), 1)
            self.assertEqual(conv_rows[0][0], "conv-offset-1")
            self.assertEqual(len(hist_rows), 1)
            self.assertEqual(hist_rows[0][1], first_end_offset)

            # Simulate log truncation/rotation (smaller than processedOffset) -> resets cleanly
            transcript.write_text(
                json.dumps(
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "content": "<USER_REQUEST>Rotated fresh session " + ("r" * 100) + "</USER_REQUEST>",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            pending_rot = atomic_queue.list_pending(config=cfg)
            self.assertEqual(pending_rot["pending_count"], 1)
            self.assertEqual(pending_rot["items"][0]["fromOffset"], 0)
            self.assertIn("Rotated fresh session", pending_rot["items"][0]["digest"])


if __name__ == "__main__":
    unittest.main()
