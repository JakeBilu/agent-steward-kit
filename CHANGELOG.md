# Changelog

All notable changes to `agent-steward-kit` are documented in this file.

## [0.2.0] - 2026-12-05

### Added
- **Cross-Platform 0-Token Deterministic Sentinel (`agent_steward_kit.sentinel`, `steward-sentinel`)**:
  - `FileDeltaGate` with persistent byte/SHA-256 cursors and file rotation handling.
  - `SqliteQueryGate` enforcing read-only (`mode=ro`) `SELECT`/`WITH` state probes.
  - `QueuePendingGate` for 0-token dream-consolidation pre-checks.
  - `ProcessLockGuard` atomic cross-platform PID lockfile with stale-PID auto-reclaim.
  - Native scheduler template generators (`--emit-schedule`) for Linux `cron`, Linux `systemd`, macOS `launchd`, and Windows `schtasks`.
- **Hot-Swappable Provider & CLI Harness Adapter (`agent_steward_kit.providers`, `steward-provider`)**:
  - Zero-dependency `urllib.request` `OpenAICompatibleClient` with built-in xAI Grok presets (`XAI_API_KEY`, `https://api.x.ai/v1/chat/completions`, `grok-4`, `grok-code-fast-1`) and OpenAI/custom endpoints.
  - `HarnessAdapter` subprocess runner supporting `grok-build`, `codex`, `claude`, and custom argv templates without `shell=True`.
  - Automatic secret scrubbing (`xai-*`, `sk-*`, `ghp_*`, `gho_*`, `github_pat_*`, `Bearer ...`) on outbound prompts, error traces, and captured harness output.
- **Cross-Platform Nightly Dream Consolidation Upgrades (`agent_steward_kit.atomic_queue`)**:
  - Explicit 3-layer anti-recursion tag guard (`check_recursion_guard`: payload check, raw binary head scan, structured JSONL/metadata inspection).
  - Byte-offset incremental cursor (`processedOffset`) with automatic reset on transcript truncation/rotation.
  - Portable SQLite (`sync_queue_to_sqlite` / `--export-sqlite`) and Markdown digest (`export_markdown_digest` / `--export-markdown`) outputs for zero harness lock-in.

## [0.1.0] - 2026-11-16

### Added
- Initial public release with `pre_tool_guard`, `session_digest`, `atomic_queue`, `vault_sync`, and `slop_gc`.
