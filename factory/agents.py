"""Agent backends for the factory. An agent here has no tools: it gets text and returns text. Code builds every
prompt, parses every answer, and decides what happens next.

Backends:
  openai   an OpenAI-compatible /v1/chat/completions endpoint (LM Studio, Ollama, llama.cpp server, vLLM).
           Loopback only unless allow_remote: the prompt carries repo text and plan data.
  command  any command that reads the whole prompt on stdin and prints the reply (a CLI agent run with no
           tools). Needs allow_remote, since the factory can't tell where the command sends the prompt. Runs in
           an empty temporary directory.
  replay   canned replies, for tests.
Standard library only.
"""
from __future__ import annotations

import ipaddress
import json
import os
import shlex
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse


class AgentError(RuntimeError):
    pass


def is_loopback_url(url: str) -> bool:
    """True only for a literal loopback address or localhost. Names other than localhost are not resolved: a
    name that resolves to loopback today can resolve elsewhere tomorrow."""
    host = (urlparse(url).hostname or "").strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class OpenAIBackend:
    kind = "openai"

    def __init__(self, url: str, model: str, *, allow_remote: bool = False, api_key_env: str | None = None,
                 timeout: int = 900, temperature: float = 0.0, max_tokens: int | None = None):
        if urlparse(url).scheme not in ("http", "https"):
            raise AgentError(f"model URL must be http(s): {url}")
        if not is_loopback_url(url) and not allow_remote:
            raise AgentError(f"{url} isn't a loopback address; the prompts carry repo text and plan data. Pass "
                             "--allow-remote-model if sending them there is approved")
        self.url = url.rstrip("/")
        self.model = model
        self.api_key = os.environ.get(api_key_env) if api_key_env else None
        self.timeout = timeout
        self.temperature = temperature
        self.max_tokens = max_tokens

    def describe(self) -> str:
        return f"openai {self.model} at {self.url}"

    def complete(self, messages: list[dict]) -> tuple[str, dict]:
        body = {"model": self.model, "messages": messages, "temperature": self.temperature, "stream": False}
        if self.max_tokens:
            body["max_tokens"] = self.max_tokens
        req = urllib.request.Request(self.url + "/chat/completions", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        if self.api_key:
            req.add_header("Authorization", f"Bearer {self.api_key}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                out = json.loads(r.read())
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:300] if e.fp else ""
            raise AgentError(f"model call failed: HTTP {e.code}: {detail or e.reason} (a prompt longer than the "
                             "model's loaded context is a common cause)") from None
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            raise AgentError(f"model call failed: {e}") from None
        try:
            text = out["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise AgentError(f"unexpected reply shape: {str(out)[:200]}") from None
        return text, dict(out.get("usage") or {})


class CommandBackend:
    kind = "command"

    def __init__(self, cmd: str, *, allow_remote: bool = False, timeout: int = 900):
        if not allow_remote:
            raise AgentError("the command backend needs --allow-remote-model: the factory can't tell where the "
                             "command sends the prompt (repo text and plan data)")
        self.argv = shlex.split(cmd)
        if not self.argv:
            raise AgentError("empty --agent-cmd")
        self.timeout = timeout

    def describe(self) -> str:
        return "command " + shlex.join(self.argv)

    def complete(self, messages: list[dict]) -> tuple[str, dict]:
        text = "\n\n".join(f"[{m['role'].upper()}]\n{m['content']}" for m in messages)
        with tempfile.TemporaryDirectory(prefix="factory-agent-") as d:
            try:
                p = subprocess.run(self.argv, input=text, capture_output=True, text=True, cwd=d,
                                   timeout=self.timeout)
            except (OSError, subprocess.TimeoutExpired) as e:
                raise AgentError(f"agent command failed: {e}") from None
        if p.returncode != 0:
            raise AgentError(f"agent command exited {p.returncode}: {p.stderr.strip()[:300]}")
        return p.stdout, {}


class ReplayBackend:
    """Replies from a list, in order (strings, or callables taking the messages). For tests."""
    kind = "replay"

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls: list[list[dict]] = []

    def describe(self) -> str:
        return "replay"

    def complete(self, messages: list[dict]) -> tuple[str, dict]:
        self.calls.append([dict(m) for m in messages])
        if not self.replies:
            raise AgentError("replay backend has no reply left")
        r = self.replies.pop(0)
        return (r(messages) if callable(r) else r), {}


class Session:
    """One agent's conversation. A correction is one more user message in the same session, so the agent keeps
    what it already read."""

    def __init__(self, backend, system: str, messages: list[dict] | None = None):
        self.backend = backend
        self.messages = messages if messages is not None else [{"role": "system", "content": system}]

    def send(self, text: str) -> tuple[str, dict, float]:
        self.messages.append({"role": "user", "content": text})
        t0 = time.monotonic()
        reply, usage = self.backend.complete(self.messages)
        self.messages.append({"role": "assistant", "content": reply})
        return reply, usage, round(time.monotonic() - t0, 2)
