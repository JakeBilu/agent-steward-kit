# agent-steward-kit

A zero-dependency, harness-agnostic Python toolkit for **0-token event-driven sentinels**, **xAI Grok / CLI harness hot-swapping**, **portable Markdown + SQLite agent memory**, and **deterministic lifecycle guardrails**.

Zero third-party dependencies — built strictly on the Python 3.11+ standard library (`tomllib`, `urllib.request`, `sqlite3`, `pathlib`, `json`, `hashlib`, `subprocess`).

## Modules

1. **`sentinel` (`steward-sentinel`)**: Cross-platform (`cron`, `systemd`, `launchd`, Windows `schtasks`) **0-token deterministic sentinel**. Runs file-delta gates, read-only SQLite state queries, queue delta probes, and atomic PID lock guards so idle polls spend strictly `0` LLM tokens and wake your coding agent only on actionable changes.
2. **`providers` (`steward-provider`)**: Zero-dependency OpenAI-compatible & **xAI Grok API** client (`XAI_API_KEY`, `grok-4`, `grok-code-fast-1`) plus a safe subprocess runner for **`grok-build`**, **`codex`**, **`claude`**, and custom CLI harnesses with automatic secret scrubbing (`xai-*`, `sk-*`, `ghp_*`, `Bearer ...`).
3. **`atomic_queue` (`steward-queue`)**: Cross-platform nightly dream consolidation queue with 3-layer anti-recursion guards, byte-offset incremental cursors, Windows-safe `os.replace()` retries, and portable **Markdown + SQLite** exports.
4. **`pre_tool_guard` (`steward-pretool-guard`)**: `PreToolUse` hook physically blocking agents from overwriting shared index/onboarding meta-files.
5. **`session_digest` (`steward-session-start`)**: `SessionStart` hook injecting bounded daily/decision digests and pending patrol items.
6. **`vault_sync` (`steward-vault`)**: Cross-platform Markdown vault locator and SHA-256 readback-verified atomic writer.
7. **`slop_gc` (`steward-gc`)**: Deterministic 4-tier anti-slop garbage collector with live-process lock checks and TTL retention.

## Installation

```bash
pip install -e .
cp steward.example.toml steward.toml
```

## Quickstart with xAI Grok API & Grok Build

Export your xAI API key and verify readiness with zero network calls:

```bash
export XAI_API_KEY="xai-..."

# Verify provider auth env, redacted headers, and CLI harness availability
steward-provider --provider xai --model grok-4 --harness grok-build --check-auth

# Preview a secret-scrubbed xAI Grok API payload (dry-run, 0 tokens)
steward-provider --provider xai --model grok-code-fast-1 \
  --prompt "Summarize pending repository deltas." --dry-run

# Run a 0-token sentinel check; wakes xAI Grok API or grok-build only if gates trigger
steward-sentinel --config steward.toml --dry-run
steward-sentinel --config steward.toml --wake --wake-mode api
steward-sentinel --config steward.toml --wake --wake-mode harness
```

Programmatic xAI Grok usage (zero external HTTP libraries):

```python
from agent_steward_kit import OpenAICompatibleClient, ProviderConfig

client = OpenAICompatibleClient(
    ProviderConfig.from_preset("xai", model="grok-code-fast-1")
)
resp = client.complete([
    {"role": "system", "content": "Be concise."},
    {"role": "user", "content": "Review the consolidation digest."},
])
print(resp.content)
```

## Harness-Agnostic Hot-Swap Architecture

All persistent agent state lives outside vendor-specific databases:

```text
[0-Token OS Scheduler: cron / systemd / launchd / Windows Task Scheduler]
                     │
                     ▼
          steward-sentinel (PID lock + file-delta + read-only SQLite)
                     │  idle -> exit 0 (0 LLM tokens)
                     ▼  delta detected
   ┌─────────────────┴──────────────────┐
   │ Hot-Swappable Execution Layer      │
   │  • xAI Grok API (grok-4 / fast)    │
   │  • grok-build / codex / claude CLI │
   └─────────────────┬──────────────────┘
                     │  auto secret-scrubbed
                     ▼
   Portable Plain-Text Memory & Ledger (Zero Harness Lock-In)
     • Markdown Vault + daily/decision digests (steward-vault)
     • Byte-offset consolidation queue + SQLite snapshot (steward-queue)
```

Switch coding harnesses or models in `steward.toml` (`[provider]`) or via CLI flags without migrating any memory files:

```bash
# Generate native OS schedules for Linux, macOS, or Windows
steward-sentinel --config steward.toml --emit-schedule cron --interval-minutes 15
steward-sentinel --config steward.toml --emit-schedule systemd --interval-minutes 15
steward-sentinel --config steward.toml --emit-schedule launchd --interval-minutes 15
steward-sentinel --config steward.toml --emit-schedule schtasks --interval-minutes 15

# Export consolidation state to portable SQLite & Markdown
steward-queue --config steward.toml --export-sqlite ./.steward_state/dream_state.sqlite3
steward-queue --config steward.toml --export-markdown ./digests/nightly.md
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
