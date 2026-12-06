"""Atomic manzai_spool writer and manzai_ack.jsonl tailer compatible with Rust src/manzai.rs.

Interface contract (PROJECT.md § Interface Contracts #1):
- Spool file: <work>/manzai_spool/{seq:016d}.json written atomically via {seq:016d}.tmp + os.replace
- Flat JSON object only (UTF-8, no nested dicts/lists)
- Required fields: seq (>0), speaker (1..=20 Unicode chars), text (non-empty), kind ("llm"|"mc")
- Optional fields: round, role (""|"maru3"|"robo"|"mc"), brain, topic, model, machine, tok_s
- Ack file: <work>/manzai_ack.jsonl (JSONL, tail-rotated by Rust at 512 KiB -> 128 KiB)
  Terminal statuses ("aired", "dropped", "skipped") take precedence over non-terminal ("queued").
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, TextIO

VALID_KINDS = frozenset({"llm", "mc"})
VALID_ROLES = frozenset({"", "maru3", "robo", "mc"})
TERMINAL_STATUSES = frozenset({"aired", "dropped", "skipped"})
MAX_SPEAKER_CHARS = 20


def _sanitize_utf8(text: str) -> str:
    return text.encode("utf-8", "replace").decode("utf-8")


def _sanitize_speaker(speaker: str) -> str:
    if not isinstance(speaker, str):
        raise ValueError("speaker must be a string")
    cleaned = _sanitize_utf8(speaker).replace("\r", " ").replace("\n", " ").replace("\t", " ").strip()
    if not cleaned:
        raise ValueError("speaker must not be empty")
    if len(cleaned) > MAX_SPEAKER_CHARS:
        cleaned = cleaned[:MAX_SPEAKER_CHARS].rstrip()
    if not cleaned:
        raise ValueError("speaker must not be empty after clamping")
    return cleaned


def _sanitize_text(text: str) -> str:
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    cleaned = _sanitize_utf8(text).strip()
    if not cleaned:
        raise ValueError("text must not be empty")
    return cleaned


_GGUF_SHARD_RE = re.compile(r"(?:-\d{5}-of-\d{5})?\.gguf$", re.IGNORECASE)


def _sanitize_model(model: str) -> str:
    """Strip local drive/directory paths and .gguf shard suffixes from model IDs."""
    cleaned = _sanitize_utf8(str(model or "")).strip()
    if not cleaned:
        return ""
    if "\\" in cleaned or "/" in cleaned:
        cleaned = re.split(r"[\\/]+", cleaned)[-1]
    cleaned = _GGUF_SHARD_RE.sub("", cleaned).strip()
    return cleaned


class Spool:
    """Text-only filesystem bridge to Rust mini_bunshinkyoku (manzai_spool + manzai_ack.jsonl)."""

    def __init__(
        self,
        work_dir: Path | str,
        no_air: bool = False,
        *,
        stream_out: TextIO | None = None,
    ) -> None:
        self.work: Path = Path(work_dir)
        self.dir: Path = self.work / "manzai_spool"
        self.ack_path: Path = self.work / "manzai_ack.jsonl"
        self.no_air: bool = bool(no_air)
        self._out: TextIO = stream_out if stream_out is not None else sys.stdout
        self._last_seq: int = 0
        self._lock = threading.Lock()
        self.last_write_monotonic: float = time.monotonic()
        self.acks: dict[int, dict[str, Any]] = {}
        self._ack_pos: int = 0
        self._ack_inode: tuple[int, int] | None = None

        if not self.no_air:
            self.dir.mkdir(parents=True, exist_ok=True)
            if self.ack_path.exists():
                st = self.ack_path.stat()
                self._ack_pos = st.st_size
                self._ack_inode = (st.st_dev, st.st_ino)

    def next_seq(self) -> int:
        """Allocate a strictly monotonic positive u64 sequence number."""
        with self._lock:
            candidate = int(time.time() * 1000) * 10
            seq = max(candidate, self._last_seq + 1, 1)
            self._last_seq = seq
            return seq

    def write(
        self,
        round_num: int,
        speaker: str,
        text: str,
        *,
        kind: str = "llm",
        brain: str = "",
        topic: str = "",
        role: str = "",
        model: str = "",
        machine: str = "",
        tok_s: float | None = None,
        en: str = "",
    ) -> int:
        """Validate and atomically publish a spool utterance, or log to stdout in no_air mode."""
        clean_speaker = _sanitize_speaker(speaker)
        clean_text = _sanitize_text(text)
        clean_en = _sanitize_utf8(str(en)).replace("\r", " ").replace("\n", " ").replace("\t", " ").strip() if en else ""

        if kind not in VALID_KINDS:
            raise ValueError(f"invalid kind {kind!r}; expected one of {sorted(VALID_KINDS)}")
        if role not in VALID_ROLES:
            raise ValueError(f"invalid role {role!r}; expected one of {sorted(VALID_ROLES)}")

        safe_round = max(0, int(round_num))
        seq = self.next_seq()

        if self.no_air:
            en_suffix = f" | EN: {clean_en}" if clean_en else ""
            self._out.write(
                f"[NO-AIR] seq={seq} r={safe_round} [{kind}/{role or '-'}] {clean_speaker}: {clean_text}{en_suffix}\n"
            )
            self._out.flush()
            self.acks[seq] = {"seq": seq, "status": "aired", "reason": "no_air"}
            return seq

        obj: dict[str, Any] = {
            "seq": seq,
            "speaker": clean_speaker,
            "text": clean_text,
            "kind": kind,
            "round": safe_round,
        }
        if role:
            obj["role"] = role
        if brain:
            obj["brain"] = _sanitize_utf8(str(brain))
        if topic:
            obj["topic"] = _sanitize_utf8(str(topic))
        if model:
            clean_model = _sanitize_model(model)
            if clean_model:
                obj["model"] = clean_model
        if machine:
            obj["machine"] = _sanitize_utf8(str(machine))
        if clean_en:
            obj["en"] = clean_en
        if tok_s is not None and not isinstance(tok_s, bool):
            try:
                tps = float(tok_s)
            except (TypeError, ValueError, OverflowError):
                tps = math.nan
            if math.isfinite(tps) and tps > 0.0:
                obj["tok_s"] = round(tps, 2)

        payload = _sanitize_utf8(json.dumps(obj, ensure_ascii=False))
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp_path = self.dir / f"{seq:016d}.tmp"
        final_path = self.dir / f"{seq:016d}.json"
        with tmp_path.open("w", encoding="utf-8", errors="replace") as f:
            f.write(payload)
            f.flush()
        os.replace(tmp_path, final_path)
        self.last_write_monotonic = time.monotonic()
        return seq

    def pending(self) -> int:
        """Count unpublished/unconsumed .json files currently in manzai_spool/."""
        if self.no_air or not self.dir.exists():
            return 0
        return sum(1 for p in self.dir.iterdir() if p.is_file() and p.suffix == ".json")

    def poll_acks(self) -> None:
        """Read new complete JSONL lines from manzai_ack.jsonl, handling rotation and partial lines."""
        if self.no_air:
            return

        try:
            with self.ack_path.open("rb") as f:
                st = os.fstat(f.fileno())
                inode = (st.st_dev, st.st_ino)
                size = st.st_size
                if self._ack_inode is not None and inode != self._ack_inode:
                    # File was atomically replaced via rename rotation; read from start.
                    self._ack_pos = 0
                elif size < self._ack_pos:
                    # File was truncated in-place; read from start.
                    self._ack_pos = 0
                self._ack_inode = inode
                if size == self._ack_pos:
                    return
                f.seek(self._ack_pos)
                data = f.read()
        except OSError:
            return

        nl = data.rfind(b"\n")
        if nl < 0:
            # Trailing partial line not yet flushed with newline; retry on next poll.
            return

        self._ack_pos += nl + 1
        chunk = data[: nl + 1].decode("utf-8", "replace")
        for line in chunk.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
            except (ValueError, RecursionError):
                continue
            if not isinstance(rec, dict):
                continue

            raw_seq = rec.get("seq")
            if isinstance(raw_seq, bool):
                continue
            try:
                seq = int(raw_seq) if raw_seq is not None else 0
            except (TypeError, ValueError, OverflowError):
                continue
            if seq <= 0:
                continue

            st = rec.get("status")
            if not isinstance(st, str) or not st:
                continue

            prev = self.acks.get(seq)
            if (
                prev is not None
                and prev.get("status") in TERMINAL_STATUSES
                and st not in TERMINAL_STATUSES
            ):
                continue
            self.acks[seq] = rec

    def status(self, seq: int) -> str | None:
        """Return latest known status for seq after polling manzai_ack.jsonl."""
        self.poll_acks()
        rec = self.acks.get(seq)
        if rec is None:
            return None
        st = rec.get("status")
        return st if isinstance(st, str) else None

    def ack_record(self, seq: int) -> dict[str, Any] | None:
        """Return the full latest ack record dict for seq."""
        self.poll_acks()
        rec = self.acks.get(seq)
        return dict(rec) if rec is not None else None

    def wait_done(
        self,
        seq: int,
        timeout: float = 30.0,
        stop_event: threading.Event | None = None,
        poll_interval: float = 0.2,
    ) -> str | None:
        """Wait until seq reaches a terminal status (aired/dropped/skipped), or return None on timeout/stop."""
        if self.no_air:
            return "aired"

        deadline = time.monotonic() + max(0.0, float(timeout))
        interval = max(0.01, float(poll_interval))

        while True:
            st = self.status(seq)
            if st in TERMINAL_STATUSES:
                return st
            if stop_event is not None and stop_event.is_set():
                return None
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return None
            wait_s = min(interval, remaining)
            if stop_event is not None:
                stop_event.wait(wait_s)
            else:
                time.sleep(wait_s)
