"""Unit tests for hot-swappable xAI Grok API client & CLI harness adapters."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from agent_steward_kit import providers  # noqa: E402
from agent_steward_kit.providers import (  # noqa: E402
    XAI_DEFAULT_BASE_URL,
    XAI_DEFAULT_MODEL,
    XAI_FAST_CODE_MODEL,
    HarnessAdapter,
    HarnessConfig,
    OpenAICompatibleClient,
    ProviderConfig,
    ProviderError,
)


class _FakeHTTPResponse:
    def __init__(self, body_dict: dict) -> None:
        self._raw = json.dumps(body_dict).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class TestXaiGrokProvider(unittest.TestCase):
    def test_xai_preset_request_auth_and_secret_scrubbing(self) -> None:
        fake_xai_key = "xai" + "-testkey0000000000000000"
        fake_gh_token = "ghp" + "_secret0000000000000000"
        fake_openai_key = "sk" + "-proj000000000000000000"

        cfg = ProviderConfig.from_preset("xai", model=XAI_FAST_CODE_MODEL)
        self.assertEqual(cfg.base_url, XAI_DEFAULT_BASE_URL)
        self.assertEqual(cfg.api_key_env, "XAI_API_KEY")
        self.assertEqual(cfg.model, "grok-code-fast-1")

        default_cfg = ProviderConfig.from_preset("grok")
        self.assertEqual(default_cfg.model, XAI_DEFAULT_MODEL)

        with mock.patch.dict(os.environ, {"XAI_API_KEY": fake_xai_key}, clear=False):
            client = OpenAICompatibleClient(cfg)
            redacted = client.redacted_headers()
            self.assertEqual(redacted["Authorization"], "Bearer [REDACTED]")
            self.assertNotIn(fake_xai_key, json.dumps(redacted))

            req = client.build_request(
                [
                    {
                        "role": "user",
                        "content": (
                            f"Check logs with {fake_xai_key}, {fake_openai_key}, "
                            f"{fake_gh_token}, and Bearer supersecretbearer12345"
                        ),
                    }
                ],
                temperature=0.1,
                max_tokens=256,
            )
            self.assertEqual(req.full_url, XAI_DEFAULT_BASE_URL)
            self.assertEqual(req.get_header("Authorization"), f"Bearer {fake_xai_key}")
            body = json.loads(req.data.decode("utf-8"))
            self.assertEqual(body["model"], "grok-code-fast-1")
            sent_text = body["messages"][0]["content"]
            self.assertNotIn("testkey0000000000000000", sent_text)
            self.assertNotIn("proj000000000000000000", sent_text)
            self.assertNotIn("secret0000000000000000", sent_text)
            self.assertNotIn("supersecretbearer12345", sent_text)
            self.assertIn("[REDACTED]", sent_text)

            fake_resp = _FakeHTTPResponse(
                {
                    "model": "grok-code-fast-1",
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": f"All clean; ignored leaked {fake_xai_key}",
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 12, "total_tokens": 32},
                }
            )
            with mock.patch.object(providers.urllib.request, "urlopen", return_value=fake_resp):
                resp = client.complete([{"role": "user", "content": "hi"}])
            self.assertEqual(resp.model, "grok-code-fast-1")
            self.assertEqual(resp.usage["total_tokens"], 32)
            self.assertNotIn("testkey0000000000000000", resp.content)
            self.assertIn("[REDACTED]", resp.content)

    def test_missing_api_key_and_scrubbed_http_error(self) -> None:
        cfg = ProviderConfig.from_preset("xai", api_key_env="STEWARD_MISSING_XAI_KEY")
        client = OpenAICompatibleClient(cfg)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("STEWARD_MISSING_XAI_KEY", None)
            with self.assertRaises(ProviderError) as ctx:
                client.resolve_api_key()
            self.assertIn("STEWARD_MISSING_XAI_KEY", str(ctx.exception))

        leaked_key = "xai" + "-errsecret00000000000000"
        cfg_with_key = ProviderConfig.from_preset("xai", api_key=leaked_key)
        client2 = OpenAICompatibleClient(cfg_with_key)
        http_err = urllib.error.HTTPError(
            url=XAI_DEFAULT_BASE_URL,
            code=401,
            msg="Unauthorized",
            hdrs={},
            fp=io.BytesIO(f"Invalid key {leaked_key}".encode("utf-8")),
        )
        with mock.patch.object(providers.urllib.request, "urlopen", side_effect=http_err):
            with self.assertRaises(ProviderError) as err_ctx:
                client2.complete([{"role": "user", "content": "ping"}])
        self.assertEqual(err_ctx.exception.status_code, 401)
        self.assertNotIn("errsecret00000000000000", str(err_ctx.exception))
        self.assertIn("[REDACTED]", str(err_ctx.exception))


class TestHarnessAdapter(unittest.TestCase):
    def test_grok_build_codex_claude_and_custom_harnesses_scrub_io(self) -> None:
        fake_xai = "xai" + "-harness0000000000000000"
        fake_gh = "ghp" + "_harness0000000000000000"

        for name, expected_bin in (
            ("grok-build", "grok-build"),
            ("codex", "codex"),
            ("claude", "claude"),
        ):
            adapter = HarnessAdapter(HarnessConfig.from_preset(name))
            res = adapter.run(f"Fix bug using {fake_xai}", dry_run=True)
            self.assertTrue(res.dry_run)
            self.assertEqual(res.command[0], expected_bin)
            self.assertNotIn("harness0000000000000000", " ".join(res.command))
            self.assertIn("[REDACTED]", " ".join(res.command))

        custom_adapter = HarnessAdapter(
            HarnessConfig.from_preset(
                "custom", command_template=["my-agent-cli", "--stdin"], use_stdin=True
            )
        )
        completed = subprocess.CompletedProcess(
            args=["my-agent-cli", "--stdin"],
            returncode=0,
            stdout=f"Done with Bearer secretbearervalue99999 and {fake_gh}",
            stderr=f"Warn key={fake_xai}",
        )
        with mock.patch.object(providers.subprocess, "run", return_value=completed) as m_run:
            res = custom_adapter.run("hello world")
        self.assertTrue(m_run.called)
        self.assertEqual(res.returncode, 0)
        self.assertNotIn("secretbearervalue99999", res.stdout)
        self.assertNotIn("harness0000000000000000", res.stdout)
        self.assertNotIn("harness0000000000000000", res.stderr)
        self.assertIn("[REDACTED]", res.stdout)
        self.assertIn("[REDACTED]", res.stderr)

    def test_cli_list_presets_and_dry_run(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = providers.main(["--list-presets"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertIn("xai", data["providers"])
        self.assertIn("grok-build", data["harnesses"])

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = providers.main(
                ["--provider", "xai", "--model", "grok-4", "--prompt", "status check", "--dry-run"]
            )
        self.assertEqual(rc2, 0)
        payload = json.loads(buf2.getvalue())
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["url"], XAI_DEFAULT_BASE_URL)
        self.assertEqual(payload["payload"]["model"], "grok-4")


if __name__ == "__main__":
    unittest.main()
