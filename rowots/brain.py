"""Zero-dependency OpenAI-compatible local LLM client (stdlib only).

Supports:
- POST /v1/chat/completions with stream=True (SSE) and stream=False (JSON)
- GET /v1/models auto-detection
- TTFT / gen_ms / tok_s metrics (preferring llama.cpp timings over wall-clock)
- Code-safe <think>...</think> stripping
- Structured BrainError classification (http, timeout, connection, empty, parse)
"""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import math
import re
import socket
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

ERROR_KINDS = frozenset({"http", "timeout", "connection", "empty", "parse"})
MAX_RESPONSE_BYTES = 8 * 1024 * 1024  # 8 MiB response cap to prevent OOM
MAX_COMPLETION_TOKENS = 10**9  # Reject absurd arbitrary-precision token counts

_FENCE_OR_TAG_RE = re.compile(r"```|</?think>", re.IGNORECASE)


class BrainError(Exception):
    """Structured error raised by Brain on HTTP, transport, timeout, parse, or empty failures."""

    def __init__(
        self,
        message: str,
        *,
        kind: str = "connection",
        http_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.kind: str = kind if kind in ERROR_KINDS else "connection"
        self.http_code: int | None = http_code
        self.message: str = message


@dataclass
class BrainResponse:
    """Structured response from an OpenAI-compatible chat completion call."""

    text: str
    raw_text: str
    ttft_ms: int
    gen_ms: int
    tokens: int
    tok_s: float | None
    tok_s_src: str
    model: str
    prompt_ms: float | None = None

    @property
    def content(self) -> str:
        """Alias for cleaned text."""
        return self.text


def normalize_base_url(url: str) -> str:
    """Normalize an OpenAI-compatible server URL to end with '/v1'."""
    u = (url or "").strip().rstrip("/")
    if not u:
        raise ValueError("base url must not be empty")
    parsed = urllib.parse.urlsplit(u)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError("base url must use http:// or https:// scheme with a host")
    if u.endswith("/v1"):
        return u
    return f"{u}/v1"


def strip_think(raw: str) -> str:
    """Strip <think>...</think> reasoning tags without corrupting fenced Python code.

    Runs in single-pass O(N) time even on adversarial inputs (e.g. '<think>' * 20000).
    """
    if not raw:
        return ""

    out: list[str] = []
    # Track prose pieces since the last preserved fenced block so a stray
    # prompt-prefixed </think> only discards preceding prose in the current segment.
    seg_prose: list[str] = []
    n = len(raw)
    pos = 0
    cursor = 0
    in_think = False
    no_more_fences = False

    while pos < n:
        m = _FENCE_OR_TAG_RE.search(raw, pos)
        if m is None:
            break
        tok = m.group(0)
        if in_think:
            if tok.lower() == "</think>":
                in_think = False
                cursor = m.end()
            pos = m.end()
            continue

        if tok == "```":
            if not no_more_fences:
                close_idx = raw.find("```", m.end())
                if close_idx != -1:
                    if m.start() > cursor:
                        seg_prose.append(raw[cursor : m.start()])
                    if seg_prose:
                        out.extend(seg_prose)
                        seg_prose.clear()
                    fence_end = close_idx + 3
                    out.append(raw[m.start() : fence_end])
                    cursor = fence_end
                    pos = fence_end
                    continue
                no_more_fences = True
            pos = m.end()
            continue

        if tok.lower() == "<think>":
            if m.start() > cursor:
                seg_prose.append(raw[cursor : m.start()])
            in_think = True
            cursor = m.end()
            pos = m.end()
            continue

        # Stray / prompt-prefixed closing </think>: discard preceding prose in this segment.
        seg_prose.clear()
        cursor = m.end()
        pos = m.end()

    if not in_think and cursor < n:
        seg_prose.append(raw[cursor:])
    if seg_prose:
        out.extend(seg_prose)

    return "".join(out).strip()


def _sanitize_utf8_str(text: str) -> str:
    """Replace unpaired UTF-16 surrogates so downstream UTF-8 encoding never crashes."""
    return text.encode("utf-8", "replace").decode("utf-8")


def tok_s_from(timings: dict[str, Any] | None, wall_tps: float | None) -> tuple[float | None, str]:
    """Select tokens/sec preferring llama.cpp timings.predicted_per_second over wall clock."""
    raw_v = (timings or {}).get("predicted_per_second")
    if raw_v is not None and not isinstance(raw_v, bool):
        try:
            v = float(raw_v)
        except (TypeError, ValueError, OverflowError):
            v = math.nan
        if math.isfinite(v) and 0.0 < v < 10000.0:
            return (v, "llama_timings")

    if wall_tps is not None and not isinstance(wall_tps, bool):
        try:
            w = float(wall_tps)
        except (TypeError, ValueError, OverflowError):
            w = math.nan
        if math.isfinite(w) and w > 0.0:
            return (w, "wall_clock")

    return (None, "")


def _opt_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        v = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return v if math.isfinite(v) else None


def _opt_token_count(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= MAX_COMPLETION_TOKENS:
        return value
    return None


def _safe_wall_tps(tokens: int, elapsed: float) -> float | None:
    if tokens <= 0 or not math.isfinite(elapsed) or elapsed <= 0.05:
        return None
    try:
        val = tokens / elapsed
    except (OverflowError, ZeroDivisionError):
        return None
    return val if math.isfinite(val) else None


def detect_model(base_url: str, timeout: float = 3.0, api_key: str = "") -> str | None:
    """Query GET <base_url>/models and return the first advertised model ID, or None."""
    try:
        endpoint = f"{normalize_base_url(base_url)}/models"
    except ValueError:
        return None

    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(endpoint, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=float(timeout)) as resp:
            raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw_bytes) > MAX_RESPONSE_BYTES:
            return None
        obj = json.loads(raw_bytes.decode("utf-8", "replace"))
    except (
        urllib.error.URLError,
        OSError,
        http.client.HTTPException,
        TimeoutError,
        ValueError,
        RecursionError,
    ):
        return None

    if not isinstance(obj, dict):
        return None

    items = obj.get("data") or obj.get("models") or []
    if not isinstance(items, list):
        return None

    for item in items:
        if not isinstance(item, dict):
            continue
        for key in ("id", "model", "name"):
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                return _sanitize_utf8_str(val.strip())
    return None


class Brain:
    """OpenAI-compatible local LLM HTTP/SSE client."""

    def __init__(
        self,
        url: str,
        model: str = "",
        name: str = "",
        timeout: float = 30.0,
        api_key: str = "",
        stream: bool = True,
    ) -> None:
        self.base_url: str = normalize_base_url(url)
        self.model: str = (model or "").strip()
        self.name: str = name or self.base_url
        self.timeout: float = float(timeout)
        self.api_key: str = api_key
        self.stream: bool = bool(stream)
        self._model_probed: bool = bool(self.model)

    def detect_model(self, timeout: float = 3.0) -> str | None:
        """Probe /v1/models on this server."""
        return detect_model(self.base_url, timeout=timeout, api_key=self.api_key)

    def resolve_model(self, fallback: str = "local-model", timeout: float = 3.0) -> str:
        """Return configured model, or probe /v1/models once and cache result."""
        if self.model:
            return self.model
        if not self._model_probed:
            self._model_probed = True
            detected = self.detect_model(timeout=timeout)
            if detected:
                self.model = detected
                return self.model
        return fallback

    def chat(
        self,
        system_or_messages: str | list[dict[str, str]],
        user: str | None = None,
        *,
        max_tokens: int = 1024,
        temperature: float = 0.4,
        stream: bool | None = None,
        timeout: float | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> BrainResponse:
        """Send a chat completion request.

        Accepts either (system: str, user: str) or (messages: list[dict[str, str]]).
        """
        if isinstance(system_or_messages, list):
            messages = system_or_messages
        else:
            messages = []
            if system_or_messages:
                messages.append({"role": "system", "content": system_or_messages})
            if user is not None:
                messages.append({"role": "user", "content": user})
        return self.chat_messages(
            messages,
            max_tokens=max_tokens,
            temperature=temperature,
            stream=stream,
            timeout=timeout,
            extra_body=extra_body,
        )

    def chat_messages(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int = 1024,
        temperature: float = 0.4,
        stream: bool | None = None,
        timeout: float | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> BrainResponse:
        """Send a raw OpenAI messages list to POST /v1/chat/completions."""
        use_stream = self.stream if stream is None else bool(stream)
        req_timeout = self.timeout if timeout is None else float(timeout)
        model_id = self.resolve_model(fallback="local-model", timeout=min(3.0, max(0.1, req_timeout)))

        body: dict[str, Any] = {
            "model": model_id,
            "messages": messages,
            "max_tokens": int(max_tokens),
            "temperature": float(temperature),
            "stream": use_stream,
            "chat_template_kwargs": {"enable_thinking": False, "reasoning_effort": "off"},
            "reasoning_format": "none",
        }
        if use_stream:
            body["stream_options"] = {"include_usage": True}
        if extra_body:
            body.update(extra_body)

        data = json.dumps(body, ensure_ascii=False).encode("utf-8", "replace")
        headers = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream" if use_stream else "application/json",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        endpoint = f"{self.base_url}/chat/completions"
        req = urllib.request.Request(endpoint, data=data, headers=headers, method="POST")

        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=req_timeout) as resp:
                if use_stream:
                    return self._read_sse(resp, t0=t0, req_timeout=req_timeout, fallback_model=model_id)
                return self._read_json(resp, t0=t0, fallback_model=model_id)
        except BrainError:
            raise
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read(512).decode("utf-8", "replace").strip()
            except Exception:
                detail = str(exc.reason)
            msg = f"HTTP {exc.code}: {detail or exc.reason}"
            raise BrainError(msg, kind="http", http_code=int(exc.code)) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (TimeoutError, socket.timeout)):
                raise BrainError(f"request timeout: {exc.reason}", kind="timeout") from exc
            raise BrainError(f"connection error: {exc.reason}", kind="connection") from exc
        except (TimeoutError, socket.timeout) as exc:
            raise BrainError(f"request timeout: {exc}", kind="timeout") from exc
        except (http.client.HTTPException, OSError) as exc:
            raise BrainError(f"connection error: {exc}", kind="connection") from exc

    def _read_sse(
        self,
        resp: Any,
        *,
        t0: float,
        req_timeout: float,
        fallback_model: str,
    ) -> BrainResponse:
        t_first: float | None = None
        chunks = 0
        parts: list[str] = []
        usage_tokens: int | None = None
        timings: dict[str, Any] = {}
        resp_model = fallback_model

        total_bytes = 0
        readline = getattr(resp, "readline", None)
        use_readline = callable(readline)
        resp_iter = None if use_readline else iter(resp)

        while True:
            if use_readline:
                remaining = MAX_RESPONSE_BYTES - total_bytes
                raw = readline(remaining + 1)
                if not raw:
                    break
            else:
                try:
                    raw = next(resp_iter)
                except StopIteration:
                    break

            raw_bytes = raw.encode("utf-8", "replace") if isinstance(raw, str) else raw
            total_bytes += len(raw_bytes)
            if total_bytes > MAX_RESPONSE_BYTES:
                raise BrainError(f"stream response exceeds {MAX_RESPONSE_BYTES} bytes", kind="parse")

            if time.monotonic() - t0 > req_timeout:
                raise BrainError(f"stream timeout after {req_timeout:.1f}s", kind="timeout")

            line = raw_bytes.decode("utf-8", "replace").strip()
            if not line or not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload == "[DONE]":
                break
            if not payload:
                continue

            try:
                obj = json.loads(payload)
            except (ValueError, RecursionError):
                continue
            if not isinstance(obj, dict):
                continue

            m = obj.get("model")
            if isinstance(m, str) and m.strip():
                resp_model = _sanitize_utf8_str(m.strip())

            t_obj = obj.get("timings")
            if isinstance(t_obj, dict):
                timings = t_obj

            u_obj = obj.get("usage")
            if isinstance(u_obj, dict):
                ct = _opt_token_count(u_obj.get("completion_tokens"))
                if ct is not None:
                    usage_tokens = ct

            choices = obj.get("choices")
            if isinstance(choices, list):
                for ch in choices:
                    if not isinstance(ch, dict):
                        continue
                    delta = ch.get("delta")
                    if not isinstance(delta, dict):
                        continue
                    piece = delta.get("content")
                    if isinstance(piece, str) and piece:
                        if t_first is None:
                            t_first = time.monotonic()
                        chunks += 1
                        parts.append(piece)

        t_end = time.monotonic()
        raw_text = _sanitize_utf8_str("".join(parts))
        cleaned = strip_think(raw_text)
        if t_first is None or not cleaned:
            raise BrainError("empty assistant response", kind="empty")

        toks = usage_tokens if usage_tokens is not None else chunks
        gen_after_first = t_end - t_first
        total_elapsed = t_end - t0
        if toks > 1 and gen_after_first > 0.05:
            wall_tps = _safe_wall_tps(toks - 1, gen_after_first)
        elif toks > 0 and total_elapsed > 0.05:
            wall_tps = _safe_wall_tps(toks, total_elapsed)
        else:
            wall_tps = None

        tok_s, tok_s_src = tok_s_from(timings, wall_tps)
        return BrainResponse(
            text=cleaned,
            raw_text=raw_text,
            ttft_ms=int((t_first - t0) * 1000),
            gen_ms=int(total_elapsed * 1000),
            tokens=toks,
            tok_s=tok_s,
            tok_s_src=tok_s_src,
            model=resp_model,
            prompt_ms=_opt_float(timings.get("prompt_ms")),
        )

    def _read_json(
        self,
        resp: Any,
        *,
        t0: float,
        fallback_model: str,
    ) -> BrainResponse:
        raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
        t_end = time.monotonic()
        if len(raw_bytes) > MAX_RESPONSE_BYTES:
            raise BrainError(f"response exceeds {MAX_RESPONSE_BYTES} bytes", kind="parse")

        try:
            obj = json.loads(raw_bytes.decode("utf-8", "replace"))
        except (ValueError, RecursionError) as exc:
            raise BrainError(f"invalid json response: {exc}", kind="parse") from exc

        if not isinstance(obj, dict):
            raise BrainError("malformed chat completion payload: expected object", kind="parse")

        choices = obj.get("choices")
        if not isinstance(choices, list) or not choices:
            raise BrainError("malformed chat completion payload: missing choices", kind="parse")

        first = choices[0]
        if not isinstance(first, dict):
            raise BrainError("malformed chat completion payload: invalid choice", kind="parse")

        msg = first.get("message")
        if not isinstance(msg, dict) or "content" not in msg:
            raise BrainError("malformed chat completion payload: missing message.content", kind="parse")

        raw_content = msg.get("content")
        if raw_content is None:
            raw_text = ""
        elif isinstance(raw_content, str):
            raw_text = _sanitize_utf8_str(raw_content)
        else:
            raise BrainError("malformed chat completion payload: non-string content", kind="parse")

        cleaned = strip_think(raw_text)
        if not cleaned:
            raise BrainError("empty assistant response", kind="empty")

        timings = obj.get("timings") if isinstance(obj.get("timings"), dict) else {}
        usage = obj.get("usage") if isinstance(obj.get("usage"), dict) else {}
        ct = _opt_token_count(usage.get("completion_tokens"))
        toks = ct if ct is not None else 0

        m = obj.get("model")
        resp_model = _sanitize_utf8_str(m.strip()) if isinstance(m, str) and m.strip() else fallback_model

        elapsed = t_end - t0
        wall_tps = _safe_wall_tps(toks, elapsed)
        tok_s, tok_s_src = tok_s_from(timings, wall_tps)
        gen_ms = int(elapsed * 1000)

        return BrainResponse(
            text=cleaned,
            raw_text=raw_text,
            ttft_ms=gen_ms,
            gen_ms=gen_ms,
            tokens=toks,
            tok_s=tok_s,
            tok_s_src=tok_s_src,
            model=resp_model,
            prompt_ms=_opt_float(timings.get("prompt_ms")),
        )
