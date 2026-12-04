"""Hot-swappable OpenAI-compatible & xAI Grok API client and CLI harness adapter.

Built strictly on Python's standard library (``urllib.request`` + ``subprocess``)
with automatic outbound/inbound secret scrubbing so switching between xAI Grok,
Grok Build, Codex, Claude Code, or custom harnesses never touches workspace state.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .atomic_queue import scrub_secrets
from .config import StewardConfig, load_config

XAI_DEFAULT_BASE_URL = "https://api.x.ai/v1/chat/completions"
XAI_DEFAULT_MODEL = "grok-4"
XAI_FAST_CODE_MODEL = "grok-code-fast-1"

OPENAI_DEFAULT_BASE_URL = "https://api.openai.com/v1/chat/completions"
OPENAI_DEFAULT_MODEL = "gpt-5-codex"

PROVIDER_PRESETS: dict[str, dict[str, str]] = {
    "xai": {
        "base_url": XAI_DEFAULT_BASE_URL,
        "api_key_env": "XAI_API_KEY",
        "default_model": XAI_DEFAULT_MODEL,
        "fast_code_model": XAI_FAST_CODE_MODEL,
    },
    "grok": {
        "base_url": XAI_DEFAULT_BASE_URL,
        "api_key_env": "XAI_API_KEY",
        "default_model": XAI_DEFAULT_MODEL,
        "fast_code_model": XAI_FAST_CODE_MODEL,
    },
    "openai": {
        "base_url": OPENAI_DEFAULT_BASE_URL,
        "api_key_env": "OPENAI_API_KEY",
        "default_model": OPENAI_DEFAULT_MODEL,
    },
}

HARNESS_PRESETS: dict[str, list[str]] = {
    "grok-build": ["grok-build", "--prompt", "{prompt}"],
    "codex": ["codex", "exec", "{prompt}"],
    "claude": ["claude", "-p", "{prompt}"],
}


class ProviderError(RuntimeError):
    """Raised when an API provider request fails (error text is always secret-scrubbed)."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(scrub_secrets(message))
        self.status_code = status_code


@dataclass(slots=True)
class ProviderConfig:
    """Configuration for an OpenAI-compatible chat completions endpoint."""

    name: str = "xai"
    base_url: str = XAI_DEFAULT_BASE_URL
    model: str = XAI_DEFAULT_MODEL
    api_key_env: str = "XAI_API_KEY"
    api_key: str | None = None
    timeout_seconds: float = 60.0
    scrub_outbound: bool = True
    extra_headers: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_preset(
        cls,
        name: str = "xai",
        *,
        model: str | None = None,
        base_url: str | None = None,
        api_key_env: str | None = None,
        api_key: str | None = None,
        timeout_seconds: float = 60.0,
        scrub_outbound: bool = True,
    ) -> "ProviderConfig":
        key = name.strip().lower()
        preset = PROVIDER_PRESETS.get(key)
        if preset is None and not base_url:
            raise ValueError(
                f"Unknown provider preset {name!r}. Supply base_url or use one of: "
                f"{', '.join(sorted(PROVIDER_PRESETS))}"
            )
        eff_base = base_url or (preset["base_url"] if preset else "")
        eff_env = api_key_env or (preset["api_key_env"] if preset else "OPENAI_API_KEY")
        eff_model = model or (preset["default_model"] if preset else "grok-4")
        return cls(
            name=key or "custom",
            base_url=eff_base,
            model=eff_model,
            api_key_env=eff_env,
            api_key=api_key,
            timeout_seconds=timeout_seconds,
            scrub_outbound=scrub_outbound,
        )

    @classmethod
    def from_steward_config(cls, config: StewardConfig) -> "ProviderConfig":
        return cls.from_preset(
            name=config.provider_name,
            model=config.provider_model or None,
            base_url=config.provider_base_url or None,
            api_key_env=config.provider_api_key_env or None,
            timeout_seconds=config.provider_timeout_seconds,
        )


@dataclass(slots=True)
class ProviderResponse:
    """Normalized response returned by OpenAICompatibleClient."""

    provider: str
    model: str
    content: str
    usage: dict[str, Any]
    finish_reason: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)


class OpenAICompatibleClient:
    """Zero-dependency urllib.request client for xAI Grok and OpenAI-compatible APIs."""

    def __init__(self, config: ProviderConfig) -> None:
        self.config = config

    def resolve_api_key(self) -> str:
        """Read API key from explicit config or configured environment variable."""
        key = (self.config.api_key or os.environ.get(self.config.api_key_env, "")).strip()
        if not key:
            raise ProviderError(
                f"Missing API key for provider '{self.config.name}'. "
                f"Set environment variable {self.config.api_key_env}."
            )
        return key

    def build_headers(self, *, require_auth: bool = True) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "agent-steward-kit/0.2.0",
        }
        headers.update(self.config.extra_headers)
        if require_auth:
            headers["Authorization"] = f"Bearer {self.resolve_api_key()}"
        return headers

    def redacted_headers(self) -> dict[str, str]:
        """Return headers safe for diagnostic logging (Authorization redacted)."""
        headers = self.build_headers(require_auth=False)
        has_key = bool((self.config.api_key or os.environ.get(self.config.api_key_env, "")).strip())
        if has_key:
            headers["Authorization"] = "Bearer [REDACTED]"
        return headers

    def _sanitize_messages(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not self.config.scrub_outbound:
            return [dict(m) for m in messages]
        cleaned: list[dict[str, Any]] = []
        for msg in messages:
            item = dict(msg)
            content = item.get("content")
            if isinstance(content, str):
                item["content"] = scrub_secrets(content)
            elif isinstance(content, list):
                new_parts: list[Any] = []
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        p_copy = dict(part)
                        p_copy["text"] = scrub_secrets(p_copy["text"])
                        new_parts.append(p_copy)
                    else:
                        new_parts.append(part)
                item["content"] = new_parts
            cleaned.append(item)
        return cleaned

    def build_payload(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = 0.2,
        max_tokens: int | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Construct OpenAI/xAI-compatible chat completions JSON body."""
        if not messages:
            raise ValueError("messages must be a non-empty list")
        payload: dict[str, Any] = {
            "model": model or self.config.model,
            "messages": self._sanitize_messages(messages),
        }
        if temperature is not None:
            payload["temperature"] = temperature
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if extra_body:
            payload.update(extra_body)
        return payload

    def build_request(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = 0.2,
        max_tokens: int | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> urllib.request.Request:
        """Build a signed urllib.request.Request ready for urlopen()."""
        payload = self.build_payload(
            messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            extra_body=extra_body,
        )
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = self.build_headers(require_auth=True)
        return urllib.request.Request(
            self.config.base_url,
            data=body,
            headers=headers,
            method="POST",
        )

    def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = 0.2,
        max_tokens: int | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> ProviderResponse:
        """Send chat completion request via urllib.request and return normalized response."""
        req = self.build_request(
            messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            extra_body=extra_body,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                raw_bytes = resp.read()
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:500]
            except Exception:
                pass
            raise ProviderError(
                f"Provider '{self.config.name}' HTTP {exc.code}: {err_body}",
                status_code=exc.code,
            ) from None
        except urllib.error.URLError as exc:
            raise ProviderError(
                f"Provider '{self.config.name}' network error: {exc.reason}"
            ) from None

        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            raise ProviderError(f"Invalid JSON from provider '{self.config.name}': {exc}") from None

        choices = data.get("choices") or []
        content = ""
        finish_reason: str | None = None
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            content = scrub_secrets(str(msg.get("content") or ""))
            finish_reason = choices[0].get("finish_reason")

        return ProviderResponse(
            provider=self.config.name,
            model=str(data.get("model") or model or self.config.model),
            content=content,
            usage=dict(data.get("usage") or {}),
            finish_reason=finish_reason,
            raw=data,
        )


@dataclass(slots=True)
class HarnessConfig:
    """Configuration for a hot-swappable CLI coding harness."""

    name: str = "grok-build"
    command_template: list[str] = field(
        default_factory=lambda: list(HARNESS_PRESETS["grok-build"])
    )
    use_stdin: bool = False
    timeout_seconds: float = 300.0
    scrub_prompt: bool = True
    scrub_output: bool = True

    @classmethod
    def from_preset(
        cls,
        name: str = "grok-build",
        *,
        command_template: list[str] | None = None,
        use_stdin: bool = False,
        timeout_seconds: float = 300.0,
    ) -> "HarnessConfig":
        key = name.strip().lower()
        if command_template:
            tpl = list(command_template)
        elif key in HARNESS_PRESETS:
            tpl = list(HARNESS_PRESETS[key])
        else:
            raise ValueError(
                f"Unknown harness preset {name!r}. Supply command_template or use one of: "
                f"{', '.join(sorted(HARNESS_PRESETS))}"
            )
        return cls(
            name=key or "custom",
            command_template=tpl,
            use_stdin=use_stdin,
            timeout_seconds=timeout_seconds,
        )

    @classmethod
    def from_steward_config(cls, config: StewardConfig) -> "HarnessConfig":
        return cls.from_preset(
            name=config.harness_name,
            command_template=config.harness_command or None,
            timeout_seconds=config.harness_timeout_seconds,
        )


@dataclass(slots=True)
class HarnessResult:
    """Normalized execution receipt from a CLI coding harness."""

    harness: str
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    dry_run: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "harness": self.harness,
            "command": self.command,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "dry_run": self.dry_run,
        }


class HarnessAdapter:
    """Subprocess runner for hot-swappable coding agent CLIs (grok-build, codex, claude, custom)."""

    def __init__(self, config: HarnessConfig) -> None:
        self.config = config

    def build_command(self, prompt: str) -> tuple[list[str], str | None]:
        """Build safe argv list (no shell=True) and optional stdin payload."""
        safe_prompt = scrub_secrets(prompt) if self.config.scrub_prompt else prompt
        has_placeholder = any("{prompt}" in part for part in self.config.command_template)
        if self.config.use_stdin or not has_placeholder:
            argv = [part for part in self.config.command_template if part != "{prompt}"]
            return argv, safe_prompt
        argv = [part.replace("{prompt}", safe_prompt) for part in self.config.command_template]
        return argv, None

    def is_available(self) -> bool:
        """Return True if the harness executable is discoverable on PATH."""
        if not self.config.command_template:
            return False
        exe = self.config.command_template[0]
        return bool(shutil.which(exe) or Path(exe).is_file())

    def run(
        self,
        prompt: str,
        *,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
        dry_run: bool = False,
    ) -> HarnessResult:
        """Execute the configured CLI harness with automatic output secret scrubbing."""
        argv, stdin_text = self.build_command(prompt)
        redacted_argv = [scrub_secrets(a) for a in argv]
        if dry_run:
            return HarnessResult(
                harness=self.config.name,
                command=redacted_argv,
                returncode=0,
                stdout="",
                stderr="",
                dry_run=True,
            )

        proc_env = os.environ.copy()
        if env:
            proc_env.update(env)

        proc = subprocess.run(
            argv,
            input=stdin_text,
            capture_output=True,
            text=True,
            cwd=str(cwd) if cwd else None,
            env=proc_env,
            timeout=self.config.timeout_seconds,
            check=False,
        )
        stdout = scrub_secrets(proc.stdout) if self.config.scrub_output else proc.stdout
        stderr = scrub_secrets(proc.stderr) if self.config.scrub_output else proc.stderr
        return HarnessResult(
            harness=self.config.name,
            command=redacted_argv,
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            dry_run=False,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Hot-swappable xAI Grok / OpenAI-compatible API & CLI harness utility"
    )
    parser.add_argument("--config", help="Path to steward.toml")
    parser.add_argument("--provider", help="Provider preset (xai, grok, openai, custom)")
    parser.add_argument("--model", help="Override model name (e.g. grok-4, grok-code-fast-1)")
    parser.add_argument("--base-url", help="Override OpenAI-compatible base URL")
    parser.add_argument("--harness", help="CLI harness preset (grok-build, codex, claude)")
    parser.add_argument("--list-presets", action="store_true", help="List built-in presets as JSON")
    parser.add_argument("--check-auth", action="store_true", help="Check provider env & harness PATH")
    parser.add_argument("--prompt", help="Prompt text for API call or harness dry-run/execution")
    parser.add_argument("--run-harness", action="store_true", help="Run CLI harness instead of HTTP API")
    parser.add_argument("--dry-run", action="store_true", help="Build scrubbed request/command without sending")
    args = parser.parse_args(argv)

    if args.list_presets:
        print(
            json.dumps(
                {
                    "providers": PROVIDER_PRESETS,
                    "harnesses": HARNESS_PRESETS,
                },
                indent=2,
            )
        )
        return 0

    cfg = load_config(args.config)
    p_cfg = ProviderConfig.from_preset(
        name=args.provider or cfg.provider_name,
        model=args.model or cfg.provider_model,
        base_url=args.base_url or cfg.provider_base_url or None,
        api_key_env=cfg.provider_api_key_env if not args.provider else None,
        timeout_seconds=cfg.provider_timeout_seconds,
    )
    h_cfg = HarnessConfig.from_preset(
        name=args.harness or cfg.harness_name,
        command_template=cfg.harness_command if (not args.harness and cfg.harness_command) else None,
        timeout_seconds=cfg.harness_timeout_seconds,
    )
    client = OpenAICompatibleClient(p_cfg)
    harness = HarnessAdapter(h_cfg)

    if args.check_auth:
        has_key = bool(os.environ.get(p_cfg.api_key_env, "").strip())
        print(
            json.dumps(
                {
                    "provider": p_cfg.name,
                    "base_url": p_cfg.base_url,
                    "model": p_cfg.model,
                    "api_key_env": p_cfg.api_key_env,
                    "api_key_present": has_key,
                    "headers_preview": client.redacted_headers(),
                    "harness": h_cfg.name,
                    "harness_available": harness.is_available(),
                },
                indent=2,
            )
        )
        return 0

    if args.prompt:
        if args.run_harness:
            res = harness.run(args.prompt, dry_run=args.dry_run)
            print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
            return 0 if res.returncode == 0 else 1

        messages = [{"role": "user", "content": args.prompt}]
        if args.dry_run:
            payload = client.build_payload(messages)
            print(
                json.dumps(
                    {
                        "dry_run": True,
                        "url": p_cfg.base_url,
                        "headers": client.redacted_headers(),
                        "payload": payload,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
        resp = client.complete(messages)
        print(
            json.dumps(
                {
                    "provider": resp.provider,
                    "model": resp.model,
                    "content": resp.content,
                    "usage": resp.usage,
                    "finish_reason": resp.finish_reason,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
