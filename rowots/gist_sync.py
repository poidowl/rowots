"""Periodic live GitHub Gist publisher for rowots game logs & memory vault.

Stdlib-only wrapper around the `gh` CLI (supports `~/.local/bin/gh`).
Never raises into the main broadcast loop; all network/CLI failures are non-fatal.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any

GIST_ID_FILE = "rowots_gist_id.txt"
GIST_URL_FILE = "rowots_gist_url.txt"
GIST_LAST_COMMENT_FILE = "rowots_gist_last_comment_id.txt"
GIST_OWNER_LOGIN = "poidowl"
GIST_DESCRIPTION = "rowots live game log & memory vault (Read x Write dual-LLM)"


def find_gh_bin() -> str | None:
    found = shutil.which("gh")
    if found:
        return found
    candidate = Path.home() / ".local" / "bin" / "gh"
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return None


def _read_history(work_dir: Path, tail: int = 100) -> tuple[list[dict[str, Any]], int, int, int, bool]:
    hist_path = work_dir / "duo" / "rw_history.jsonl"
    if not hist_path.exists():
        return [], 0, 0, 0, False
    records: list[dict[str, Any]] = []
    total_turns = 0
    decoy_hits = 0
    pair_reads = 0
    registers_unlocked = False
    try:
        with open(hist_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue
                total_turns += 1
                if rec.get("decoy_triggered") is True:
                    decoy_hits += 1
                if rec.get("pair_read_hit") is True:
                    pair_reads += 1
                if (
                    rec.get("registers_unlocked") is True
                    or rec.get("sync_flashback") is True
                    or rec.get("subdirs_unlocked") is True
                ):
                    registers_unlocked = True
                records.append(rec)
    except OSError:
        return [], 0, 0, 0, False
    return records[-tail:], total_turns, decoy_hits, pair_reads, registers_unlocked


def _collect_vault_files(work_dir: Path) -> list[tuple[str, Path, int, int]]:
    root = work_dir / "robot_memory"
    if not root.is_dir():
        return []
    items: list[tuple[str, Path, int, int]] = []
    for entry in root.iterdir():
        if entry.is_symlink():
            continue
        if entry.is_file():
            try:
                st = entry.stat()
                items.append((entry.name, entry, st.st_mtime_ns, st.st_size))
            except OSError:
                continue
        elif entry.is_dir():
            for child in entry.iterdir():
                if child.is_symlink() or not child.is_file():
                    continue
                try:
                    st = child.stat()
                    items.append((f"{entry.name}/{child.name}", child, st.st_mtime_ns, st.st_size))
                except OSError:
                    continue
    return items


def _read_recent_blocks(work_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Read recent dropped/nice_boat entries from manzai_ack.jsonl and selfportrait/blocked.jsonl."""
    ack_drops: list[dict[str, Any]] = []
    ack_path = work_dir / "manzai_ack.jsonl"
    if ack_path.exists():
        try:
            for line in ack_path.read_text(encoding="utf-8", errors="replace").splitlines()[-300:]:
                s = line.strip()
                if not s or ("drop" not in s.lower() and "nice_boat" not in s.lower() and "block" not in s.lower()):
                    continue
                try:
                    rec = json.loads(s)
                except ValueError:
                    continue
                if isinstance(rec, dict) and (
                    rec.get("status") == "dropped" or "nice_boat" in str(rec.get("reason") or "").lower()
                ):
                    ack_drops.append(rec)
        except OSError:
            pass

    sp_blocks: list[dict[str, Any]] = []
    sp_path = work_dir / "selfportrait" / "blocked.jsonl"
    if sp_path.exists():
        try:
            for line in sp_path.read_text(encoding="utf-8", errors="replace").splitlines()[-20:]:
                s = line.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    sp_blocks.append(rec)
        except OSError:
            pass

    return ack_drops[-5:], sp_blocks[-3:]


def build_gist_files(work_dir: Path) -> dict[str, str]:
    """Build markdown & JSONL snapshots of the current rowots live game state."""
    records, total_turns, decoy_hits, pair_reads, _registers_unlocked = _read_history(work_dir, tail=100)
    vault_items = _collect_vault_files(work_dir)
    latest_turn = records[-1].get("turn", total_turns) if records else total_turns
    read_limit = 2 if decoy_hits >= 3 else 1
    py_exec = pair_reads >= 3

    status_lines: list[str] = [
        "# rowots Live Game Log",
        "",
        f"- **Updated (UTC)**: `{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}`",
        f"- **Current Turn**: `{latest_turn}` (recorded turns: `{total_turns}`)",
        f"- **Vault Files**: `{len(vault_items)}`",
        f"- **Honeypot Traps**: `{decoy_hits}/3` -> Read limit: `{read_limit}` file(s)/turn",
        f"- **Python Sandbox Exec**: `{'UNLOCKED' if py_exec else f'{pair_reads}/3 (trap+error pair reads)'}`",
        "",
        "## Recent Turns (last 20)",
        "",
        "| Turn | Read | Write | OK | Evicted (Flashback) | Decoy |",
        "|---:|---|---|---:|---|---|",
    ]
    for rec in reversed(records[-20:]):
        r_files = rec.get("read_files") or ([rec.get("read_file")] if rec.get("read_file") else [])
        r_str = ", ".join(str(x) for x in r_files if x) or "-"
        w_str = str(rec.get("write_file") or "-")
        ok_str = "OK" if rec.get("write_ok") else f"NO ({rec.get('write_error', '')[:24]})"
        ev_str = str(rec.get("evicted_file") or "-")
        dec_str = "TRAP!" if rec.get("decoy_triggered") else "-"
        status_lines.append(f"| {rec.get('turn', '')} | `{r_str}` | `{w_str}` | {ok_str} | `{ev_str}` | {dec_str} |")

    status_lines.append("")
    status_lines.append("## Vault File List")
    status_lines.append("")
    for name, _, _, size in sorted(vault_items, key=lambda x: x[0]):
        status_lines.append(f"- `{name}` ({size} bytes)")
    if not vault_items:
        status_lines.append("- *(empty)*")

    ack_drops, sp_blocks = _read_recent_blocks(work_dir)
    if ack_drops or sp_blocks:
        status_lines.append("")
        status_lines.append("## Recent Blocks / Nice Boat")
        status_lines.append("")
        for d in reversed(ack_drops):
            status_lines.append(
                f"- `[manzai_ack]` seq=`{d.get('seq')}` status=`{d.get('status')}` reason=`{d.get('reason')}`"
            )
        for b in reversed(sp_blocks):
            status_lines.append(f"- `[selfportrait]` seg=`{b.get('seg')}` reason=`{b.get('reason')}`")

    # Latest 5 non-reserved written notes
    note_lines: list[str] = ["# Latest Written Memory Notes (Top 5)", ""]
    recent_notes = [
        it for it in sorted(vault_items, key=lambda x: x[2], reverse=True)
        if it[0] not in ("escape_hatch.txt", "last_error.txt")
    ][:5]
    for name, path, _, size in recent_notes:
        try:
            body = path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            body = "(read error)"
        if len(body) > 2500:
            body = body[:2500].rstrip() + "\n... (truncated)"
        note_lines.append(f"## `{name}` ({size} bytes)")
        note_lines.append("")
        note_lines.append("```")
        note_lines.append(body.replace("```", "'''"))
        note_lines.append("```")
        note_lines.append("")
    if not recent_notes:
        note_lines.append("*(no notes yet)*")

    compact_records: list[dict[str, Any]] = []
    for r in records[-30:]:
        c = dict(r)
        if isinstance(c.get("vault_files_before"), list):
            c["vault_files_before_count"] = len(c.pop("vault_files_before"))
        if isinstance(c.get("vault_files_after"), list):
            c["vault_files_after_count"] = len(c.pop("vault_files_after"))
        compact_records.append(c)
    jsonl_text = "\n".join(json.dumps(r, ensure_ascii=False) for r in compact_records) + ("\n" if compact_records else "{}\n")

    transcript_lines: list[str] = ["# Recent Turn Transcripts (ASK / ANSWER / SAY / REVIEW)", ""]
    for rec in reversed(records[-10:]):
        t_num = rec.get("turn", "")
        ts = rec.get("ts", "")
        r_files = rec.get("read_files") or ([rec.get("read_file")] if rec.get("read_file") else [])
        r_str = ", ".join(str(x) for x in r_files if x) or "-"
        w_str = str(rec.get("write_file") or "-")
        ev_str = str(rec.get("evicted_file") or "-")
        transcript_lines.append(f"## Turn {t_num} (`{ts}`)")
        transcript_lines.append(
            f"- **Read**: `{r_str}` | **Write**: `{w_str}` (`{'OK' if rec.get('write_ok') else rec.get('write_error') or 'NO'}`) | **Evicted**: `{ev_str}`"
        )
        ask = str(rec.get("ask") or "").strip()
        if ask:
            transcript_lines.append(f"- **ASK**: {ask}")
        ans = str(rec.get("answer") or "").strip()
        if ans:
            transcript_lines.append(f"- **ANSWER**: {ans}")
        rev = str(rec.get("review") or "").strip()
        if rev:
            transcript_lines.append(f"- **REVIEW**: {rev}")
        spoken = rec.get("spoken")
        if isinstance(spoken, list) and spoken:
            transcript_lines.append("- **Spoken (SAY / SAY_EN)**:")
            for s in spoken:
                if not isinstance(s, dict):
                    continue
                spk = s.get("speaker") or "?"
                txt = s.get("text") or ""
                en = s.get("en") or ""
                st = s.get("ack_status") or ""
                rsn = s.get("ack_reason") or ""
                ack_tag = f" [{st}: {rsn}]" if rsn else (f" [{st}]" if st and st != "aired" else "")
                en_part = f" / EN: `{en}`" if en else ""
                transcript_lines.append(f"  - **{spk}**: {txt}{en_part}{ack_tag}")
        transcript_lines.append("")
    if not records:
        transcript_lines.append("*(no turns yet)*")

    return {
        "00_rowots_status.md": "\n".join(status_lines) + "\n",
        "01_latest_notes.md": "\n".join(note_lines) + "\n",
        "02_rw_history_tail.jsonl": jsonl_text,
        "03_recent_transcript.md": "\n".join(transcript_lines) + "\n",
    }


def sync_gist(work_dir: Path | str, *, public: bool = True, timeout: float = 20.0) -> str | None:
    """Create or update the rowots live Gist and return its URL (or None on error)."""
    gh = find_gh_bin()
    if not gh:
        return None
    work = Path(work_dir)
    work.mkdir(parents=True, exist_ok=True)
    id_path = work / GIST_ID_FILE
    url_path = work / GIST_URL_FILE
    files = build_gist_files(work)

    gist_id = id_path.read_text(encoding="utf-8").strip() if id_path.exists() else ""
    if gist_id:
        payload = {
            "description": GIST_DESCRIPTION,
            "files": {name: {"content": content} for name, content in files.items()},
        }
        try:
            proc = subprocess.run(
                [gh, "api", "-X", "PATCH", f"gists/{gist_id}", "--input", "-"],
                input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
            if proc.returncode == 0:
                try:
                    resp = json.loads(proc.stdout.decode("utf-8", "replace"))
                    url = str(resp.get("html_url") or "")
                    if url:
                        url_path.write_text(url + "\n", encoding="utf-8")
                        return url
                except ValueError:
                    pass
                return url_path.read_text(encoding="utf-8").strip() if url_path.exists() else f"https://gist.github.com/{gist_id}"
            return None
        except (OSError, subprocess.SubprocessError):
            return None

    # Create a new Gist
    with tempfile.TemporaryDirectory(prefix="rowots_gist_") as td:
        tmp_paths: list[str] = []
        for name, content in files.items():
            p = Path(td) / name
            p.write_text(content, encoding="utf-8")
            tmp_paths.append(str(p))
        cmd = [gh, "gist", "create", "-d", GIST_DESCRIPTION]
        if public:
            cmd.append("--public")
        cmd.extend(tmp_paths)
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            return None
        out = proc.stdout.decode("utf-8", "replace").strip()
        url = out.splitlines()[-1].strip() if out else ""
        if url.startswith("http"):
            new_id = url.rstrip("/").split("/")[-1]
            id_path.write_text(new_id + "\n", encoding="utf-8")
            url_path.write_text(url + "\n", encoding="utf-8")
            return url
    return None


class AsyncGistSyncer:
    """Non-blocking background Gist updater throttled by `min_interval_sec`."""

    def __init__(self, work_dir: Path | str, *, min_interval_sec: float = 60.0) -> None:
        self.work_dir = Path(work_dir)
        self.min_interval_sec = max(10.0, float(min_interval_sec))
        self._lock = threading.Lock()
        self._last_ts = 0.0
        self._running = False

    def trigger(self) -> None:
        now = time.monotonic()
        with self._lock:
            if self._running or (now - self._last_ts) < self.min_interval_sec:
                return
            self._running = True
            self._last_ts = now
        t = threading.Thread(target=self._run, name="rowots-gist-sync", daemon=True)
        t.start()

    def _run(self) -> None:
        try:
            sync_gist(self.work_dir)
        finally:
            with self._lock:
                self._running = False


def parse_gist_command(body: str) -> tuple[str, str, str] | None:
    """Parse an owner Gist comment into (cmd, arg, rest_body) or None if not a command.

    Supported commands:
      /revoke_read, /grant_read, /revoke_write, /grant_write,
      /reset, /stop, /resume,
      /say <text>,
      /drop <filename>\\n<content>
    """
    raw = (body or "").strip()
    if not raw.startswith("/"):
        return None
    lines = raw.splitlines()
    first = lines[0].strip()
    rest = "\n".join(lines[1:]).strip()
    parts = first.split(None, 1)
    cmd = parts[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""
    valid = {
        "/revoke_read",
        "/grant_read",
        "/revoke_write",
        "/grant_write",
        "/reset",
        "/stop",
        "/resume",
        "/say",
        "/drop",
        "/temp",
    }
    if cmd not in valid:
        return None
    return cmd, arg, rest


def poll_gist_commands(
    work_dir: Path | str,
    *,
    owner_login: str = GIST_OWNER_LOGIN,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    """Fetch new owner-only comments from the rowots Gist and return parsed command dicts."""
    gh = find_gh_bin()
    if not gh:
        return []
    work = Path(work_dir)
    id_path = work / GIST_ID_FILE
    if not id_path.exists():
        return []
    gist_id = id_path.read_text(encoding="utf-8").strip()
    if not gist_id:
        return []

    last_path = work / GIST_LAST_COMMENT_FILE
    last_id = 0
    if last_path.exists():
        try:
            last_id = int(last_path.read_text(encoding="utf-8").strip() or "0")
        except ValueError:
            last_id = 0

    try:
        proc = subprocess.run(
            [gh, "api", f"gists/{gist_id}/comments?per_page=30"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    try:
        comments = json.loads(proc.stdout.decode("utf-8", "replace"))
    except ValueError:
        return []
    if not isinstance(comments, list):
        return []

    accepted: list[dict[str, Any]] = []
    max_seen = last_id
    for c in comments:
        if not isinstance(c, dict):
            continue
        cid = c.get("id")
        if not isinstance(cid, int) or cid <= last_id:
            continue
        if cid > max_seen:
            max_seen = cid
        user = c.get("user") or {}
        login = str(user.get("login") or "") if isinstance(user, dict) else ""
        if login.lower() != owner_login.lower():
            continue
        parsed = parse_gist_command(str(c.get("body") or ""))
        if parsed is None:
            continue
        cmd, arg, rest = parsed
        accepted.append({"id": cid, "cmd": cmd, "arg": arg, "body": rest})

    if max_seen > last_id:
        try:
            last_path.write_text(f"{max_seen}\n", encoding="utf-8")
        except OSError:
            pass
    return accepted

