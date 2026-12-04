"""Cross-platform atomic JSON/SQLite/Markdown consolidation queue with 3-layer recursion guards."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import StewardConfig, load_config

ALLOWED_STOP_REASONS = {"NO_TOOL_CALL", "MAX_INVOCATIONS"}

_TOKEN_PREFIXES = "|".join(
    [
        "xai" + "-",
        "sk" + "-",
        "ghp" + "_",
        "github" + "_pat_",
        "gho" + "_",
        "x" + "oxb-",
        "x" + "oxp-",
        "AI" + "za",
    ]
)

_SECRET_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{12,}", re.I), r"\1[REDACTED]"),
    (re.compile(rf"\b({_TOKEN_PREFIXES})[A-Za-z0-9_\-]{{10,}}"), r"\1[REDACTED]"),
    (
        re.compile(
            r"((?:api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?)"
            r"[A-Za-z0-9._\-/+]{8,}",
            re.I,
        ),
        r"\1[REDACTED]",
    ),
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_path(raw: str | Path) -> str:
    """Normalize a local filesystem path cleanly across Linux, macOS, and Windows."""
    s = str(raw).strip()
    if not s:
        return ""
    return str(Path(os.path.expandvars(os.path.expanduser(s))))


def _to_portable_posix(raw: str | Path) -> str:
    """Render a path with forward slashes for portable Markdown/SQLite artifacts."""
    return str(raw).replace("\\", "/")


def scrub_secrets(text: str) -> str:
    """Redact common token/secret patterns (xai-, sk-, ghp_, Bearer, etc.) before persisting."""
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def atomic_write_json(path: str | Path, data: dict[str, Any], max_attempts: int = 5) -> None:
    """Write JSON atomically via PID temp file, retrying Windows PermissionError on replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = Path(f"{target}.tmp.{os.getpid()}")
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        for attempt in range(max_attempts):
            try:
                os.replace(tmp_path, target)
                break
            except PermissionError:
                if attempt == max_attempts - 1:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def _queue_paths(config: StewardConfig) -> tuple[Path, Path]:
    state_dir = Path(_normalize_path(config.state_dir))
    return state_dir / "dream_queue.json", state_dir / "dream_history.jsonl"


def _sqlite_path(config: StewardConfig) -> Path:
    if config.queue_sqlite_path:
        return Path(_normalize_path(config.queue_sqlite_path))
    return Path(_normalize_path(config.state_dir)) / "dream_state.sqlite3"


def _effective_recursion_tags(config: StewardConfig) -> list[str]:
    tags: list[str] = []
    for t in [config.session_tag, *config.anti_recursion_tags]:
        cleaned = str(t).strip()
        if cleaned and cleaned not in tags:
            tags.append(cleaned)
    return tags


def _load_queue(queue_file: Path) -> dict[str, Any]:
    if not queue_file.is_file():
        return {"version": 2, "items": {}}
    try:
        data = json.loads(queue_file.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("items"), dict):
            return data
    except Exception:
        pass
    return {"version": 2, "items": {}}


def check_recursion_guard(
    transcript_path: str | Path,
    last_user: str = "",
    session_tags: list[str] | None = None,
    head_scan_bytes: int = 8192,
) -> dict[str, Any]:
    """Run the 3-layer anti-recursion guard on a transcript and payload.

    Layer 1: Trigger payload ``last_user`` contains any consolidation tag.
    Layer 2: Raw head bytes (``head_scan_bytes``) of the transcript file contain a tag.
    Layer 3: First 5 structured JSONL records contain a tag in content or
             metadata markers (``origin == "steward_dream"`` / ``is_consolidation_session``).
    """
    tags = [t for t in (session_tags or ["[STEWARD_CONSOLIDATION_SESSION]"]) if t]

    # Layer 1: Payload input check
    for tag in tags:
        if tag in last_user:
            return {
                "is_dream": True,
                "blocked_layer": "layer1_payload",
                "matched_tag": tag,
                "has_user_explicit": False,
                "line_count": 0,
            }

    tpath = Path(transcript_path)
    if not tpath.is_file():
        return {
            "is_dream": False,
            "blocked_layer": None,
            "matched_tag": None,
            "has_user_explicit": False,
            "line_count": 0,
        }

    # Layer 2: Fast raw binary head scan
    with tpath.open("rb") as fb:
        head_text = fb.read(head_scan_bytes).decode("utf-8", errors="replace")
    for tag in tags:
        if tag in head_text:
            return {
                "is_dream": True,
                "blocked_layer": "layer2_head_bytes",
                "matched_tag": tag,
                "has_user_explicit": False,
                "line_count": 0,
            }

    # Layer 3: Structured JSONL inspection (early records + metadata markers)
    has_user_explicit = False
    line_count = 0
    with tpath.open("r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            raw_s = raw.strip()
            if not raw_s:
                continue
            line_count += 1
            try:
                rec = json.loads(raw_s)
            except Exception:
                continue
            if not isinstance(rec, dict):
                continue
            if line_count <= 5:
                content = rec.get("content", "")
                if isinstance(content, str):
                    for tag in tags:
                        if tag in content:
                            return {
                                "is_dream": True,
                                "blocked_layer": "layer3_jsonl_record",
                                "matched_tag": tag,
                                "has_user_explicit": False,
                                "line_count": line_count,
                            }
                meta = rec.get("metadata")
                if rec.get("is_consolidation_session") is True or (
                    isinstance(meta, dict)
                    and (
                        meta.get("origin") == "steward_dream"
                        or meta.get("is_consolidation_session") is True
                    )
                ):
                    return {
                        "is_dream": True,
                        "blocked_layer": "layer3_metadata",
                        "matched_tag": "metadata.origin=steward_dream",
                        "has_user_explicit": False,
                        "line_count": line_count,
                    }
            if rec.get("source") == "USER_EXPLICIT":
                has_user_explicit = True

    return {
        "is_dream": False,
        "blocked_layer": None,
        "matched_tag": None,
        "has_user_explicit": has_user_explicit,
        "line_count": line_count,
    }


def _inspect_transcript_meta(
    transcript_path: str, session_tag: str, head_scan_bytes: int
) -> tuple[bool, bool, int]:
    """Return (is_dream_tagged, has_user_explicit, line_count)."""
    res = check_recursion_guard(
        transcript_path=transcript_path,
        last_user="",
        session_tags=[session_tag],
        head_scan_bytes=head_scan_bytes,
    )
    return bool(res["is_dream"]), bool(res["has_user_explicit"]), int(res["line_count"])


def _extract_user_request_text(content: str) -> str:
    m = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", content, re.S)
    text = m.group(1) if m else content
    return scrub_secrets(re.sub(r"\s+", " ", text).strip())


def _extract_delta_digest(
    transcript_path: str | Path,
    from_line: int,
    max_chars: int,
    from_offset: int | None = None,
) -> tuple[int, str, int]:
    """Extract concise USER_INPUT and PLANNER_RESPONSE delta lines.

    Supports both line-index cursors and byte-offset incremental cursors.
    Returns ``(total_lines, digest_text, end_byte_offset)``.
    """
    tpath = Path(transcript_path)
    file_size = tpath.stat().st_size
    lines_out: list[str] = []

    use_byte_cursor = from_offset is not None and 0 < from_offset <= file_size
    start_line = from_line if use_byte_cursor else 0
    if from_offset is not None and from_offset > file_size:
        # Transcript rotated or truncated: reset safely from byte 0
        from_line = 0
        from_offset = 0
        use_byte_cursor = False

    if use_byte_cursor and from_offset is not None:
        line_idx = start_line
        with tpath.open("rb") as fb:
            fb.seek(from_offset)
            for raw_b in fb:
                raw_s = raw_b.decode("utf-8", errors="replace").strip()
                if not raw_s:
                    continue
                idx = line_idx
                line_idx += 1
                try:
                    rec = json.loads(raw_s)
                except Exception:
                    continue
                _append_digest_line(rec, idx, lines_out)
            end_offset = fb.tell()
        total_lines = line_idx
    else:
        total_lines = 0
        with tpath.open("rb") as fb:
            for raw_b in fb:
                raw_s = raw_b.decode("utf-8", errors="replace").strip()
                if not raw_s:
                    continue
                idx = total_lines
                total_lines += 1
                if idx < from_line:
                    continue
                try:
                    rec = json.loads(raw_s)
                except Exception:
                    continue
                _append_digest_line(rec, idx, lines_out)
            end_offset = fb.tell()

    digest = "\n".join(lines_out)
    if len(digest) > max_chars:
        digest = digest[-max_chars:]
        nl = digest.find("\n")
        if nl != -1 and nl < len(digest) - 1:
            digest = "...(earlier turns omitted)...\n" + digest[nl + 1 :]
    return total_lines, digest, end_offset


def _append_digest_line(rec: Any, idx: int, lines_out: list[str]) -> None:
    if not isinstance(rec, dict):
        return
    rtype = rec.get("type")
    content = rec.get("content")
    if not isinstance(content, str) or not content.strip():
        return
    if rtype == "USER_INPUT" and rec.get("source") == "USER_EXPLICIT":
        lines_out.append(f"[USER L{idx}] {_extract_user_request_text(content)}")
    elif rtype == "PLANNER_RESPONSE" and rec.get("source") == "MODEL":
        cleaned = scrub_secrets(re.sub(r"\s+", " ", content).strip())
        if len(cleaned) > 600:
            cleaned = cleaned[:600] + "..."
        lines_out.append(f"[AGENT L{idx}] {cleaned}")


def enqueue_payload(payload: dict[str, Any], config: StewardConfig | None = None) -> bool:
    """Enqueue an eligible conversation payload; returns True if persisted."""
    cfg = config or load_config()
    queue_file, _ = _queue_paths(cfg)
    cid = str(payload.get("conversationId") or "").strip()
    tpath = _normalize_path(payload.get("transcriptPath") or "")
    last_user = str(payload.get("lastUserInput") or "")
    reason = str(payload.get("terminationReason") or "").strip()

    if not cid or not tpath:
        return False
    if not os.path.isfile(tpath):
        return False
    if reason not in ALLOWED_STOP_REASONS:
        return False

    live_size = os.path.getsize(tpath)
    queue = _load_queue(queue_file)
    existing = queue["items"].get(cid, {})
    processed_offset = int(
        existing.get("processedOffset", existing.get("processedSize") or 0)
    )
    last_processed_line = int(existing.get("lastProcessedLine") or 0)

    # Handle log truncation / rotation gracefully
    if live_size < processed_offset:
        processed_offset = 0
        last_processed_line = 0

    if live_size <= processed_offset + cfg.min_delta_bytes:
        return False

    guard = check_recursion_guard(
        transcript_path=tpath,
        last_user=last_user,
        session_tags=_effective_recursion_tags(cfg),
        head_scan_bytes=cfg.head_scan_bytes,
    )
    if guard["is_dream"] or not guard["has_user_explicit"]:
        return False

    entry = {
        "conversationId": cid,
        "transcriptPath": tpath,
        "artifactDirectoryPath": _normalize_path(payload.get("artifactDirectoryPath") or ""),
        "cwd": _normalize_path(payload.get("cwd") or ""),
        "status": "pending",
        "processedSize": processed_offset,
        "processedOffset": processed_offset,
        "lastProcessedLine": last_processed_line,
        "observedSize": live_size,
        "observedLines": int(guard["line_count"]),
        "terminationReason": reason,
        "lastUserPreview": scrub_secrets(last_user.strip())[:160],
        "lastEnqueuedAt": _utc_now(),
        "lastDreamedAt": existing.get("lastDreamedAt"),
    }
    queue["version"] = 2
    queue["items"][cid] = entry
    queue["updatedAt"] = _utc_now()
    atomic_write_json(queue_file, queue)
    return True


def list_pending(max_chars: int = 12000, config: StewardConfig | None = None) -> dict[str, Any]:
    """Return pending conversations with live byte-offset delta and scrubbed turn digest."""
    cfg = config or load_config()
    queue_file, _ = _queue_paths(cfg)
    queue = _load_queue(queue_file)
    pending_entries: list[tuple[str, dict[str, Any], int, int, int]] = []
    for cid, entry in queue.get("items", {}).items():
        if entry.get("status") != "pending":
            continue
        tpath = _normalize_path(entry.get("transcriptPath", ""))
        if not tpath or not os.path.isfile(tpath):
            continue
        live_size = os.path.getsize(tpath)
        proc_offset = int(entry.get("processedOffset", entry.get("processedSize") or 0))
        from_line = int(entry.get("lastProcessedLine") or 0)
        if live_size < proc_offset:
            proc_offset = 0
            from_line = 0
        if live_size <= proc_offset + cfg.min_delta_bytes:
            continue
        pending_entries.append((cid, entry, live_size, proc_offset, from_line))

    if not pending_entries:
        return {"pending_count": 0, "items": []}

    per_item_chars = max(1200, max_chars // len(pending_entries))
    out_items: list[dict[str, Any]] = []
    for cid, entry, live_size, proc_offset, from_line in pending_entries:
        tpath = _normalize_path(entry["transcriptPath"])
        to_line, digest, end_offset = _extract_delta_digest(
            tpath, from_line, per_item_chars, from_offset=proc_offset
        )
        out_items.append(
            {
                "conversationId": cid,
                "transcriptPath": tpath,
                "fromLine": from_line,
                "toLine": to_line,
                "fromOffset": proc_offset,
                "toOffset": end_offset,
                "deltaBytes": live_size - proc_offset,
                "digest": digest,
            }
        )
    return {"pending_count": len(out_items), "items": out_items}


def mark_done(
    cid: str,
    notes: str = "",
    skills: str = "",
    config: StewardConfig | None = None,
) -> dict[str, Any]:
    """Mark a queued conversation processed up to its live byte offset & line count."""
    cfg = config or load_config()
    queue_file, history_file = _queue_paths(cfg)
    queue = _load_queue(queue_file)
    entry = queue.get("items", {}).get(cid)
    if not entry:
        return {"ok": False, "error": f"Unknown conversationId: {cid}"}

    tpath = _normalize_path(entry.get("transcriptPath", ""))
    live_size = (
        os.path.getsize(tpath)
        if tpath and os.path.isfile(tpath)
        else int(entry.get("observedSize") or 0)
    )
    line_count = int(entry.get("observedLines") or 0)
    if tpath and os.path.isfile(tpath):
        with open(tpath, "r", encoding="utf-8", errors="replace") as f:
            line_count = sum(1 for raw in f if raw.strip())

    prev_line = int(entry.get("lastProcessedLine") or 0)
    prev_offset = int(entry.get("processedOffset", entry.get("processedSize") or 0))
    now = _utc_now()
    entry["processedSize"] = live_size
    entry["processedOffset"] = live_size
    entry["lastProcessedLine"] = line_count
    entry["observedSize"] = live_size
    entry["observedLines"] = line_count
    entry["status"] = "done"
    entry["lastDreamedAt"] = now
    queue["version"] = 2
    queue["updatedAt"] = now
    atomic_write_json(queue_file, queue)

    notes_list = [s.strip() for s in notes.split(",") if s.strip()] if notes else []
    skills_list = [s.strip() for s in skills.split(",") if s.strip()] if skills else []
    audit = {
        "timestamp": now,
        "conversationId": cid,
        "fromLine": prev_line,
        "toLine": line_count,
        "fromOffset": prev_offset,
        "toOffset": live_size,
        "processedSize": live_size,
        "notes": notes_list,
        "skills": skills_list,
    }
    _append_jsonl(history_file, audit)
    if cfg.queue_sqlite_path:
        sync_queue_to_sqlite(cfg, db_path=cfg.queue_sqlite_path)
    return {"ok": True, **audit}


def sync_queue_to_sqlite(
    config: StewardConfig | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist consolidation queue and audit history to a portable SQLite database."""
    cfg = config or load_config()
    queue_file, history_file = _queue_paths(cfg)
    queue = _load_queue(queue_file)
    target_db = Path(_normalize_path(db_path)) if db_path else _sqlite_path(cfg)
    target_db.parent.mkdir(parents=True, exist_ok=True)

    history_rows: list[dict[str, Any]] = []
    if history_file.is_file():
        for raw in history_file.read_text(encoding="utf-8", errors="replace").splitlines():
            s = raw.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
                if isinstance(rec, dict):
                    history_rows.append(rec)
            except Exception:
                continue

    conn = sqlite3.connect(str(target_db))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS conversations (
                conversation_id TEXT PRIMARY KEY,
                transcript_path TEXT NOT NULL,
                status TEXT NOT NULL,
                processed_offset INTEGER NOT NULL,
                last_processed_line INTEGER NOT NULL,
                observed_size INTEGER NOT NULL,
                observed_lines INTEGER NOT NULL,
                termination_reason TEXT,
                last_user_preview TEXT,
                last_enqueued_at TEXT,
                last_dreamed_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dream_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                from_line INTEGER NOT NULL,
                to_line INTEGER NOT NULL,
                from_offset INTEGER NOT NULL,
                to_offset INTEGER NOT NULL,
                notes_json TEXT NOT NULL,
                skills_json TEXT NOT NULL,
                UNIQUE(timestamp, conversation_id, to_offset)
            )
            """
        )

        items = queue.get("items", {})
        for cid, entry in items.items():
            conn.execute(
                """
                INSERT INTO conversations (
                    conversation_id, transcript_path, status,
                    processed_offset, last_processed_line,
                    observed_size, observed_lines,
                    termination_reason, last_user_preview,
                    last_enqueued_at, last_dreamed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(conversation_id) DO UPDATE SET
                    transcript_path=excluded.transcript_path,
                    status=excluded.status,
                    processed_offset=excluded.processed_offset,
                    last_processed_line=excluded.last_processed_line,
                    observed_size=excluded.observed_size,
                    observed_lines=excluded.observed_lines,
                    termination_reason=excluded.termination_reason,
                    last_user_preview=excluded.last_user_preview,
                    last_enqueued_at=excluded.last_enqueued_at,
                    last_dreamed_at=excluded.last_dreamed_at
                """,
                (
                    cid,
                    _to_portable_posix(entry.get("transcriptPath", "")),
                    str(entry.get("status", "pending")),
                    int(entry.get("processedOffset", entry.get("processedSize") or 0)),
                    int(entry.get("lastProcessedLine") or 0),
                    int(entry.get("observedSize") or 0),
                    int(entry.get("observedLines") or 0),
                    str(entry.get("terminationReason") or ""),
                    scrub_secrets(str(entry.get("lastUserPreview") or "")),
                    entry.get("lastEnqueuedAt"),
                    entry.get("lastDreamedAt"),
                ),
            )

        for row in history_rows:
            conn.execute(
                """
                INSERT OR IGNORE INTO dream_history (
                    timestamp, conversation_id, from_line, to_line,
                    from_offset, to_offset, notes_json, skills_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(row.get("timestamp") or ""),
                    str(row.get("conversationId") or ""),
                    int(row.get("fromLine") or 0),
                    int(row.get("toLine") or 0),
                    int(row.get("fromOffset") or 0),
                    int(row.get("toOffset", row.get("processedSize") or 0)),
                    json.dumps(row.get("notes") or [], ensure_ascii=False),
                    json.dumps(row.get("skills") or [], ensure_ascii=False),
                ),
            )
        conn.commit()
    finally:
        conn.close()

    return {
        "ok": True,
        "sqlite_path": str(target_db),
        "conversations_synced": len(queue.get("items", {})),
        "history_rows_synced": len(history_rows),
    }


def render_markdown_digest(
    max_chars: int = 12000,
    config: StewardConfig | None = None,
    title: str | None = None,
) -> str:
    """Render pending consolidation deltas as harness-agnostic plain-text Markdown."""
    cfg = config or load_config()
    pending = list_pending(max_chars=max_chars, config=cfg)
    now = _utc_now()
    header = title or f"Nightly Memory Consolidation Digest ({now[:10]})"
    lines = [
        f"# {header}",
        "",
        f"- Generated: `{now}`",
        f"- Pending conversations: `{pending['pending_count']}`",
        f"- Anti-recursion tag: `{cfg.session_tag}`",
        "",
    ]
    if not pending["items"]:
        lines.append("_No actionable transcript deltas pending consolidation._")
        return "\n".join(lines) + "\n"

    for item in pending["items"]:
        lines.extend(
            [
                f"## Conversation `{item['conversationId']}`",
                "",
                f"- Source: `{_to_portable_posix(item['transcriptPath'])}`",
                f"- Byte cursor: `{item['fromOffset']}` -> `{item['toOffset']}` (+{item['deltaBytes']} bytes)",
                f"- Line cursor: `{item['fromLine']}` -> `{item['toLine']}`",
                "",
                "```text",
                scrub_secrets(item["digest"] or "(no user/agent turns in delta)"),
                "```",
                "",
            ]
        )
    return "\n".join(lines)


def export_markdown_digest(
    out_path: str | Path,
    max_chars: int = 12000,
    config: StewardConfig | None = None,
) -> dict[str, Any]:
    """Write a portable Markdown consolidation digest atomically."""
    target = Path(_normalize_path(out_path))
    target.parent.mkdir(parents=True, exist_ok=True)
    md = render_markdown_digest(max_chars=max_chars, config=config)
    tmp_path = Path(f"{target}.tmp.{os.getpid()}")
    try:
        tmp_path.write_text(md, encoding="utf-8", newline="\n")
        os.replace(tmp_path, target)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    return {"ok": True, "markdown_path": str(target), "bytes": len(md.encode("utf-8"))}


def export_consolidation_bundle(
    markdown_path: str | Path,
    sqlite_path: str | Path | None = None,
    max_chars: int = 12000,
    config: StewardConfig | None = None,
) -> dict[str, Any]:
    """Export both portable Markdown digest and SQLite state snapshot (zero harness lock-in)."""
    cfg = config or load_config()
    md_res = export_markdown_digest(markdown_path, max_chars=max_chars, config=cfg)
    sql_res = sync_queue_to_sqlite(cfg, db_path=sqlite_path)
    return {"ok": True, "markdown": md_res, "sqlite": sql_res}


def get_status(config: StewardConfig | None = None) -> dict[str, Any]:
    """Return queue summary counts and entries."""
    cfg = config or load_config()
    queue_file, history_file = _queue_paths(cfg)
    queue = _load_queue(queue_file)
    items = queue.get("items", {})
    pending = [k for k, v in items.items() if v.get("status") == "pending"]
    done = [k for k, v in items.items() if v.get("status") == "done"]
    return {
        "queue_file": str(queue_file),
        "history_file": str(history_file),
        "total": len(items),
        "pending_count": len(pending),
        "done_count": len(done),
        "items": items,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Atomic consolidation queue CLI")
    parser.add_argument("--config", help="Path to steward.toml")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--enqueue-from-stdin", action="store_true")
    group.add_argument("--pending", action="store_true")
    group.add_argument("--mark-done", metavar="CONVERSATION_ID")
    group.add_argument("--status", action="store_true")
    group.add_argument("--export-sqlite", metavar="DB_PATH", help="Sync queue & history to SQLite")
    group.add_argument("--export-markdown", metavar="MD_PATH", help="Render portable Markdown digest")
    parser.add_argument("--max-chars", type=int, default=12000)
    parser.add_argument("--notes", default="")
    parser.add_argument("--skills", default="")
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    if args.enqueue_from_stdin:
        try:
            raw = sys.stdin.read()
            payload = json.loads(raw) if raw.strip() else {}
            enqueue_payload(payload, cfg)
        except Exception:
            pass
        print(json.dumps({"decision": "stop"}))
        return 0
    if args.pending:
        print(json.dumps(list_pending(args.max_chars, cfg), ensure_ascii=False, indent=2))
        return 0
    if args.mark_done:
        res = mark_done(args.mark_done, args.notes, args.skills, cfg)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1
    if args.export_sqlite:
        res = sync_queue_to_sqlite(cfg, db_path=args.export_sqlite)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.export_markdown:
        res = export_markdown_digest(args.export_markdown, max_chars=args.max_chars, config=cfg)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    print(json.dumps(get_status(cfg), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
