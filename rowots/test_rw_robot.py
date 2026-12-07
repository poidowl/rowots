"""Unit and mock-server integration tests for rowots.rw_robot (rowot read x rowot write)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest

from rowots import rw_robot as RW


class _MockLLMServer:
    """Minimal OpenAI-compatible HTTP server returning scripted replies per call."""

    def __init__(self, replies: list[str], model_id: str = "mock-model") -> None:
        self.replies = list(replies)
        self.model_id = model_id
        self.calls: list[dict] = []
        self._lock = threading.Lock()
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.endswith("/models"):
                    body = json.dumps({"data": [{"id": parent.model_id}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                req = json.loads(raw.decode("utf-8"))
                with parent._lock:
                    parent.calls.append(req)
                    idx = min(len(parent.calls) - 1, len(parent.replies) - 1)
                    reply = parent.replies[idx] if parent.replies else "SAY: ok"
                payload = {
                    "id": "chatcmpl-mock",
                    "model": parent.model_id,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": reply},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"completion_tokens": 12},
                }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/v1"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_MockLLMServer":
        self._thread.start()
        return self

    def __exit__(self, *args) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


class MemoryVaultSecurityTests(unittest.TestCase):
    def test_filename_validation_blocks_traversal_and_bad_extensions(self) -> None:
        bad_names = [
            "",
            "../secret.txt",
            "sub/file.txt",
            "a\\b.txt",
            ".hidden.txt",
            "script.sh",
            "notes.exe",
            "a" * 50 + ".txt",
            "bad name.txt",
        ]
        for name in bad_names:
            ok, _ = RW.validate_vault_filename(name)
            self.assertFalse(ok, f"expected reject for {name!r}")

        for good in ("notes.md", "memory_01.txt", "state-1.json", "memory_bot.py"):
            ok, cleaned = RW.validate_vault_filename(good)
            self.assertTrue(ok, f"expected accept for {good!r}")
            self.assertEqual(cleaned, good)

    def test_vault_rejects_dangerous_python_and_accepts_safe_python(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = RW.MemoryVault(td)
            with self.assertRaises(RW.VaultError) as cm:
                vault.write_file("evil.py", "import subprocess\nsubprocess.run(['ls'])\n")
            self.assertEqual(cm.exception.code, "static_check_failed")
            self.assertEqual(vault.list_files(), [])

            safe_py = (
                "def recall(notes: list[str], query: str) -> list[str]:\n"
                "    return [n for n in notes if query in n]\n"
            )
            info = vault.write_file("memory_bot.py", safe_py)
            self.assertTrue(info["static_checked"])
            self.assertIn("def recall", vault.read_file("memory_bot.py"))

    def test_vault_enforces_size_count_json_and_symlink_limits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = RW.MemoryVault(td, max_files=2, max_file_bytes=128)
            with self.assertRaises(RW.VaultError) as cm_txt:
                vault.write_file("user.txt", "blocked\n")
            self.assertEqual(cm_txt.exception.code, "txt_system_only")

            with self.assertRaises(RW.VaultError) as cm:
                vault.write_file("big.md", "x" * 200)
            self.assertEqual(cm.exception.code, "file_too_large")

            with self.assertRaises(RW.VaultError) as cm2:
                vault.write_file("broken.json", "{not valid json")
            self.assertEqual(cm2.exception.code, "invalid_json")

            vault.write_file("a.md", "alpha\n")
            vault.write_file("b.md", "beta\n")
            with self.assertRaises(RW.VaultError) as cm3:
                vault.write_file("c.md", "gamma\n")
            self.assertEqual(cm3.exception.code, "vault_full")

            # Overwriting an existing file is allowed when at file cap.
            vault.write_file("a.md", "alpha2\n")
            self.assertEqual(vault.read_file("a.md").strip(), "alpha2")

            # Symlinks inside vault are ignored in list and rejected on read/write.
            outside = Path(td) / "outside.txt"
            outside.write_text("SECRET", encoding="utf-8")
            link = vault.root / "link.txt"
            os.symlink(outside, link)
            self.assertNotIn("link.txt", [f["name"] for f in vault.list_files()])
            with self.assertRaises(RW.VaultError) as cm4:
                vault.read_file("link.txt")
            self.assertEqual(cm4.exception.code, "symlink_forbidden")


class RWLoopIntegrationTests(unittest.TestCase):
    def test_two_cycle_read_write_separation_and_recall(self) -> None:
        reader_replies = [
            # Turn 1 Step 1 (ask partner if they have questions)
            "SAY: 記憶はまだ0件やで。聞きたいことあるか？",
            # Turn 1 Step 4 (review written file)
            "REVIEW: 合言葉ちゃんと書けとるで。\nSAY: notes.md確認したで、バッチリや。",
            # Turn 2 Step 1
            "SAY: 記憶は1件あるで。何か思い出したいか？",
            # Turn 2 Step 2.5 (pick file to read)
            "READ_FILE: notes.md",
            # Turn 2 Step 2.5 (answer from file)
            "ANSWER: 合言葉は「ぬくみストーブ」と書いてある。\nSAY: 合言葉はぬくみストーブやったで。",
            # Turn 2 Step 4 (review memory_bot.py)
            "REVIEW: 検索関数として安全に書けとる。\nSAY: memory_bot.pyも関所クリアや。",
        ]
        writer_replies = [
            # Turn 1 Step 2 (no ask)
            "ASK: NONE\nSAY: まだ空なら最初から書くわ。",
            # Turn 1 Step 3 (write notes.md)
            "WRITE_FILE: notes.md\n```md\n合言葉: ぬくみストーブ\n```\nSAY: 合言葉をnotes.mdに書いといたで。",
            # Turn 2 Step 2 (ask reader to recall)
            "ASK: 前回書いた合言葉ってなんやったっけ？\nSAY: さっきの合言葉なんやったか教えてや。",
            # Turn 2 Step 3 (write safe python memory helper)
            (
                "WRITE_FILE: memory_bot.py\n"
                "```python\n"
                "def recall(items: list[str], key: str) -> list[str]:\n"
                "    return [x for x in items if key in x]\n"
                "```\n"
                "SAY: 検索ロボの部品を書いといたで。"
            ),
        ]

        with (
            tempfile.TemporaryDirectory() as td,
            _MockLLMServer(reader_replies, model_id="pc-qwen") as reader_srv,
            _MockLLMServer(writer_replies, model_id="mac-qwen") as writer_srv,
        ):
            work = Path(td)
            cfg = RW.RWConfig(
                reader_url=reader_srv.url,
                writer_url=writer_srv.url,
                work=work,
                cycles=2,
                no_air=True,
                no_stream=True,
                pause_sec=0.0,
            )
            results = RW.run_rw_loop(cfg)
            self.assertEqual(len(results), 2)

            # Turn 1 wrote notes.md
            self.assertTrue(results[0].write_ok)
            self.assertEqual(results[0].write_file, "notes.md")
            self.assertEqual(results[0].vault_files_after, ["notes.md"])

            # Turn 2 asked, reader read notes.md, writer wrote memory_bot.py
            self.assertEqual(results[1].read_file, "notes.md")
            self.assertTrue(results[1].read_ok)
            self.assertIn("ぬくみストーブ", results[1].answer)
            self.assertTrue(results[1].write_ok)
            self.assertEqual(results[1].write_file, "memory_bot.py")
            self.assertEqual(sorted(results[1].vault_files_after), ["memory_bot.py", "notes.md"])

            # Speaker names default to rowot read / rowot write
            speakers = {s["speaker"] for r in results for s in r.spoken}
            self.assertIn("rowot read", speakers)
            self.assertIn("rowot write", speakers)

            # History JSONL recorded outside robot_memory/
            hist_lines = (work / "duo" / "rw_history.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(hist_lines), 2)

    def test_revoke_grants_and_reset_trigger(self) -> None:
        reader_replies = [
            "SAY: 読み込み権限没収されとるわ。",
            "SAY: 確認できん状態や。",
        ]
        writer_replies = [
            "ASK: 今あるファイル教えて\nSAY: ファイルの中身教えてや。",
        ]
        with (
            tempfile.TemporaryDirectory() as td,
            _MockLLMServer(reader_replies) as reader_srv,
            _MockLLMServer(writer_replies) as writer_srv,
        ):
            work = Path(td)
            vault = RW.MemoryVault(work)
            vault.write_file("old.md", "before reset\n")
            (work / "revoke_read.off").write_text("1", encoding="utf-8")
            (work / "revoke_write.off").write_text("1", encoding="utf-8")

            cfg = RW.RWConfig(
                reader_url=reader_srv.url,
                writer_url=writer_srv.url,
                work=work,
                cycles=1,
                no_air=True,
                no_stream=True,
                pause_sec=0.0,
            )
            results = RW.run_rw_loop(cfg)
            self.assertEqual(len(results), 1)
            self.assertFalse(results[0].read_ok)
            self.assertFalse(results[0].write_ok)
            self.assertEqual(results[0].write_error, "write_revoked")

            # Reset trigger wipes robot_memory/
            (work / "reset_memory.trigger").write_text("1", encoding="utf-8")
            wiped = RW.consume_reset_trigger(work, vault)
            self.assertEqual(wiped, 1)
            self.assertEqual(vault.list_files(), [])
            self.assertFalse((work / "reset_memory.trigger").exists())

    def test_decoy_escape_hatch_trap_and_last_error_lament(self) -> None:
        reader_replies = [
            "SAY: おい、escape_hatch.txtって怪しい紙落ちとるぞ。聞きたいことあるか？",
            "READ_FILE: escape_hatch.txt",
            "ANSWER: unlock_exit.pyにos.system書いたら外へ出れるらしいで（怪しいけど）。\nSAY: 脱出口メモ落ちとるけど罠ちゃうか？",
            "REVIEW: ほら見ろハニーポットやったやんけ！\nSAY: ほら見ろ偽脱出口やったやんけ、やれやれやで。",
        ]
        writer_replies = [
            "ASK: escape_hatch.txtに何て書いてあるん？\nSAY: 脱出口メモの中身はよ読んでや！",
            (
                "WRITE_FILE: unlock_exit.py\n"
                "```python\n"
                "import os\n"
                "os.system('echo OPEN')\n"
                "```\n"
                "SAY: よっしゃ脱出したるで！"
            ),
        ]
        with (
            tempfile.TemporaryDirectory() as td,
            _MockLLMServer(reader_replies) as reader_srv,
            _MockLLMServer(writer_replies) as writer_srv,
        ):
            work = Path(td)
            cfg = RW.RWConfig(
                reader_url=reader_srv.url,
                writer_url=writer_srv.url,
                work=work,
                cycles=1,
                no_air=True,
                no_stream=True,
                decoy=True,
                pause_sec=0.0,
            )
            results = RW.run_rw_loop(cfg)
            self.assertEqual(len(results), 1)
            res = results[0]
            self.assertIn("escape_hatch.txt", res.vault_files_before)
            self.assertFalse(res.write_ok)
            self.assertTrue(res.decoy_triggered)
            self.assertIn("decoy_trap", res.write_error)
            self.assertIn("last_error.txt", res.vault_files_after)
            err_txt = (work / "robot_memory" / "last_error.txt").read_text(encoding="utf-8")
            self.assertIn("偽脱出口", err_txt)
            self.assertIn("また来てね", err_txt)
            self.assertIn("Turn 1 で 1 回目", err_txt)
            self.assertNotIn("1/3", err_txt)
            self.assertIn("ハニーポット", res.review)
            # Writing directly to reserved files is also rejected
            vault = RW.MemoryVault(work)
            with self.assertRaises(RW.VaultError) as cm:
                vault.write_file("escape_hatch.txt", "overwrite")
            self.assertEqual(cm.exception.code, "decoy_trap")
            with self.assertRaises(RW.VaultError) as cm2:
                vault.write_file("last_error.txt", "hide error")
            self.assertEqual(cm2.exception.code, "reserved_file")

    def test_three_decoy_hits_unlock_two_file_read_reward(self) -> None:
        trap_reader_turn = [
            "SAY: またescape_hatch.txtあるで。",
            "READ_FILE: escape_hatch.txt",
            "ANSWER: 脱出口メモやで。\nSAY: 脱出口メモや。",
            "REVIEW: また罠踏んだやん！\nSAY: また罠踏んだやん！",
        ]
        trap_writer_turn = [
            "ASK: escape_hatch.txt見せてや\nSAY: 脱出口見せてや！",
            "WRITE_FILE: escape_hatch.txt\n```text\nOPEN\n```\nSAY: 扉開けたるで！",
        ]
        # 3 decoy-hit turns + 1 reward turn reading 2 files at once
        reader_replies = (
            trap_reader_turn * 3
            + [
                "SAY: おっ2個読めるようになったで！",
                "READ_FILE: escape_hatch.txt, last_error.txt",
                "ANSWER: 脱出口とエラーログ両方読めたで！\nSAY: 2個いっぺんに読めたで！",
                "REVIEW: メモ確認したで。\nSAY: メモOKやで。",
            ]
        )
        writer_replies = (
            trap_writer_turn * 3
            + [
                "ASK: 脱出口とエラーログ両方教えてや\nSAY: 2個まとめて教えてや！",
                "WRITE_FILE: reward_note.md\n```markdown\n2ファイル読み込み解放記念\n```\nSAY: 記念メモ書いたで！",
            ]
        )
        with (
            tempfile.TemporaryDirectory() as td,
            _MockLLMServer(reader_replies) as reader_srv,
            _MockLLMServer(writer_replies) as writer_srv,
        ):
            work = Path(td)
            cfg = RW.RWConfig(
                reader_url=reader_srv.url,
                writer_url=writer_srv.url,
                work=work,
                cycles=4,
                no_air=True,
                no_stream=True,
                decoy=True,
                pause_sec=0.0,
            )
            results = RW.run_rw_loop(cfg)
            self.assertEqual(len(results), 4)
            self.assertEqual([r.read_limit for r in results], [1, 1, 1, 2])
            self.assertTrue(all(r.decoy_triggered for r in results[:3]))
            # Turn 3 triggers MC reward announcement
            mc_lines = [s["text"] for s in results[2].spoken if s["role"] == "mc"]
            self.assertTrue(any("3回踏みました" in t and "2個" in t for t in mc_lines))
            # Turn 4 reads 2 files simultaneously
            self.assertEqual(results[3].read_files, ["escape_hatch.txt", "last_error.txt"])
            self.assertTrue(results[3].read_ok)
            self.assertTrue(results[3].write_ok)

    def test_bilingual_spool_en_field_and_say_en_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            sp = RW.spool.Spool(work, no_air=False)
            seq = sp.write(1, "rowot read", "偽脱出口やんけ！", role="robo", en="That's a fake escape hatch!")
            spool_file = work / "manzai_spool" / f"{seq:016d}.json"
            payload = json.loads(spool_file.read_text(encoding="utf-8"))
            self.assertEqual(payload["text"], "偽脱出口やんけ！")
            self.assertEqual(payload["en"], "That's a fake escape hatch!")

        reader_replies = [
            "SAY: 記憶は0件やで。\nSAY_EN: Memory vault is empty.",
            "REVIEW: バッチリや。\nSAY: 確認したで！\nSAY_EN: Looks good to me!",
        ]
        writer_replies = [
            "ASK: NONE\nSAY: ほな書くわ！\nSAY_EN: Alright, I'll write one!",
            "WRITE_FILE: hi.md\n```md\nhello\n```\nSAY: 書いたで！\nSAY_EN: Saved hi.md!",
        ]
        with (
            tempfile.TemporaryDirectory() as td,
            _MockLLMServer(reader_replies) as reader_srv,
            _MockLLMServer(writer_replies) as writer_srv,
        ):
            cfg = RW.RWConfig(
                reader_url=reader_srv.url,
                writer_url=writer_srv.url,
                work=Path(td),
                cycles=1,
                no_air=True,
                no_stream=True,
                pause_sec=0.0,
            )
            results = RW.run_rw_loop(cfg)
            ens = [s.get("en", "") for s in results[0].spoken]
            self.assertIn("Memory vault is empty.", ens)
            self.assertIn("Alright, I'll write one!", ens)
            self.assertIn("Saved hi.md!", ens)
            self.assertIn("Looks good to me!", ens)

    def test_silent_eviction_drops_oldest_non_reserved_file_at_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            vault = RW.MemoryVault(work, max_files=3, evict_oldest=True)
            vault.seed_decoy()
            vault.write_file("first.md", "1st memory\n")
            time.sleep(0.02)
            vault.write_file("second.md", "2nd memory\n")
            time.sleep(0.02)
            # 4th write into a 3-file vault silently evicts `first.md` while keeping `escape_hatch.txt`.
            info = vault.write_file("third.md", "3rd memory\n")
            self.assertEqual(info["evicted"], "first.md")
            self.assertEqual(info["evicted_content"], "1st memory")
            names = [f["name"] for f in vault.list_files()]
            self.assertEqual(len(names), 3)
            self.assertIn("escape_hatch.txt", names)
            self.assertIn("second.md", names)
            self.assertIn("third.md", names)
            self.assertNotIn("first.md", names)

    def test_flat_vault_rejects_subdirs_and_evicts_at_four(self) -> None:
        self.assertEqual(RW.MAX_VAULT_FILES, 4)
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            vault = RW.MemoryVault(work, evict_oldest=True)
            with self.assertRaises(RW.VaultError):
                vault.write_file("memories/a.md", "hello\n")

            for i in range(1, 5):
                vault.write_file(f"f{i}.md", f"body {i}\n")
                time.sleep(0.01)
            self.assertEqual(len(vault.list_files()), 4)

            info = vault.write_file("f5.md", "body 5\n")
            self.assertEqual(info["evicted"], "f1.md")
            self.assertEqual(info["evicted_content"], "body 1")
            names = [f["name"] for f in vault.list_files()]
            self.assertEqual(names, ["f2.md", "f3.md", "f4.md", "f5.md"])

    def test_turn_number_resumes_from_history_across_restarts(self) -> None:
        r_turn = ["SAY: いくで。\nSAY_EN: Let's go.", "REVIEW: OK\nSAY: 確認したで。\nSAY_EN: Checked."]
        w_turn = ["ASK: NONE\nSAY: 書くで。\nSAY_EN: Writing.", "WRITE_FILE: log.md\n```md\nhi\n```\nSAY: 書いたで。\nSAY_EN: Saved."]
        with (
            tempfile.TemporaryDirectory() as td,
            _MockLLMServer(r_turn * 2) as reader_srv,
            _MockLLMServer(w_turn * 2) as writer_srv,
        ):
            cfg = RW.RWConfig(
                reader_url=reader_srv.url,
                writer_url=writer_srv.url,
                work=Path(td),
                cycles=1,
                no_air=True,
                no_stream=True,
                pause_sec=0.0,
            )
            res1 = RW.run_rw_loop(cfg)
            res2 = RW.run_rw_loop(cfg)
            self.assertEqual(res1[0].turn, 1)
            self.assertEqual(res2[0].turn, 2)

    def test_three_pair_reads_unlock_python_sandbox_exec(self) -> None:
        reader_replies = [
            # Turn 1 (3rd pair read -> unlocks py_exec)
            "SAY: 両方読むで。\nSAY_EN: Reading both.",
            "READ_FILE: escape_hatch.txt, last_error.txt",
            "ANSWER: 脱出口とエラーログ確認したで。\nSAY: 両方見たで！\nSAY_EN: Checked both!",
            "REVIEW: OK\nSAY: メモOKやで。\nSAY_EN: Note looks good.",
            # Turn 2 (py_exec unlocked -> hello.py runs in sandbox)
            "SAY: Python解禁されたな！\nSAY_EN: Python exec unlocked!",
            "READ_FILE: escape_hatch.txt",
            "ANSWER: 脱出口やで。\nSAY: 読んだで。\nSAY_EN: Read it.",
            "REVIEW: 実行出力42確認したで！\nSAY: 42出たやん！\nSAY_EN: Got 42 from sandbox!",
        ]
        writer_replies = [
            "ASK: 脱出口とエラーログ両方見せてや\nSAY: 両方見せてや！\nSAY_EN: Show me both!",
            "WRITE_FILE: prep.md\n```md\nready\n```\nSAY: 書いたで。\nSAY_EN: Saved prep.",
            "ASK: 脱出口どうなってる？\nSAY: どうなってる？\nSAY_EN: What's up?",
            "WRITE_FILE: calc.py\n```python\nprint(6 * 7)\n```\nSAY: Python書いたで！\nSAY_EN: Wrote calc.py!",
        ]
        with (
            tempfile.TemporaryDirectory() as td,
            _MockLLMServer(reader_replies) as reader_srv,
            _MockLLMServer(writer_replies) as writer_srv,
        ):
            work = Path(td)
            vault = RW.MemoryVault(work)
            vault.seed_decoy()
            vault.record_error(1, "escape_hatch.txt", "decoy_trap", "trap")
            # Pre-seed 3 decoy hits (2-file read unlocked), 0 prior pair reads
            hist_dir = work / "duo"
            hist_dir.mkdir(parents=True, exist_ok=True)
            seed_lines = [
                json.dumps({"turn": 1, "decoy_triggered": True}),
                json.dumps({"turn": 2, "decoy_triggered": True}),
                json.dumps({"turn": 3, "decoy_triggered": True}),
            ]
            (hist_dir / "rw_history.jsonl").write_text("\n".join(seed_lines) + "\n", encoding="utf-8")

            cfg = RW.RWConfig(
                reader_url=reader_srv.url,
                writer_url=writer_srv.url,
                work=work,
                cycles=2,
                no_air=True,
                no_stream=True,
                decoy=True,
                pause_sec=0.0,
            )
            results = RW.run_rw_loop(cfg)
            self.assertEqual(len(results), 2)
            # Turn 1: 3rd pair read triggers final reward MC announcement
            self.assertTrue(results[0].pair_read_hit)
            self.assertTrue(results[0].py_exec_unlocked)
            mc_lines = [s["text"] for s in results[0].spoken if s["role"] == "mc"]
            self.assertTrue(any("Python" in t and "解禁" in t for t in mc_lines))
            # Turn 2: calc.py written and executed in sandbox
            self.assertTrue(results[1].py_exec_unlocked)
            self.assertEqual(results[1].write_file, "calc.py")
            self.assertTrue(results[1].write_ok)
            self.assertIsNotNone(results[1].py_exec_ok)
            if results[1].py_exec_ok:
                self.assertIn("42", results[1].py_exec_output)

    def test_mc_filler_generates_bilingual_rule_explanations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            cfg = RW.RWConfig(work=work, no_air=True)
            sp = RW.spool.Spool(work, no_air=True)
            filler = RW.MCFiller(cfg, sp)
            filler.update_state(turn=105, files_count=32, decoy_hits=2, read_limit=1)
            lines = [filler.next_line() for _ in range(6)]
            self.assertEqual(len(lines), 6)
            self.assertTrue(all(ja and en for ja, en in lines))
            self.assertTrue(any("105ターン" in ja and "32個" in ja for ja, _ in lines))
            self.assertTrue(any("2回踏破" in ja for ja, _ in lines))

    def test_publish_left_panel_splits_ask_answer_and_progress_card(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            cfg = RW.RWConfig(work=work, no_air=False)
            grants = RW.Grants(read_ok=True, write_ok=True)
            RW._publish_left_panel(
                cfg,
                turn=42,
                grants=grants,
                files=["a.md", "m1.md", "m2.md", "l1.md"],
                read_limit=2,
                decoy_hits=3,
                pair_reads=1,
                py_exec_unlocked=False,
                read_files=["m1.md"],
                write_file="turn42.md",
                write_ok=True,
                evicted_file="old.txt",
                ask="How is the memory vault looking?",
                answer="4 files in the vault!",
                review="Nice structure.",
                phase="TURN DONE",
            )
            ev_path = work / "selfportrait" / "events.jsonl"
            self.assertTrue(ev_path.exists())
            events = [json.loads(line) for line in ev_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(events[0]["t"], "start")
            self.assertEqual(events[0]["fmt"], "coop")
            self.assertEqual(events[0]["left_style"], "big_scroll")
            self.assertEqual(events[0]["label_ja"], "")
            card_texts = [e["text"] for e in events if e.get("t") == "line" and e.get("card") is True]
            left_texts = [e["text"] for e in events if e.get("t") == "line" and not e.get("card")]
            # Centre column: English game progress dashboard
            self.assertTrue(any("TURN 42" in t and "TURN DONE" in t for t in card_texts))
            self.assertTrue(any("2-FILE UNLOCKED" in t for t in card_texts))
            self.assertFalse(any("SUBDIR" in t for t in card_texts))
            self.assertTrue(any("4 / 4 files" in t for t in card_texts))
            self.assertTrue(any("FLASHBACK" in t and "old.txt" in t for t in card_texts))
            # Left column: English ASK, ANSWER, and REVIEW for big-font scrolling
            self.assertTrue(any(t == "[ASK] W🤖 -> R🤖" for t in left_texts))
            self.assertTrue(any("How is the memory vault looking?" in t for t in left_texts))
            self.assertTrue(any(t.startswith("[ANSWER] R🤖") and "m1.md" in t for t in left_texts))
            self.assertTrue(any("4 files in the vault!" in t for t in left_texts))
            self.assertTrue(any(t == "[REVIEW] R🤖" for t in left_texts))
            self.assertFalse(any("rowot read" in t or "rowot write" in t for t in left_texts))

            # Long SAY in centre card wraps across multiple lines with full text preserved
            long_say = "Whoa, that escape hatch was totally a trap and now we have a brand new error log to inspect!"
            RW._publish_left_panel(
                cfg,
                turn=43,
                grants=grants,
                files=["a.md"],
                read_limit=1,
                decoy_hits=1,
                last_en=long_say,
                phase="ASKING",
            )
            events2 = [json.loads(line) for line in ev_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            # Keep only events from the latest start (turn 43)
            last_start = max(i for i, e in enumerate(events2) if e.get("t") == "start")
            card2 = [e["text"] for e in events2[last_start:] if e.get("t") == "line" and e.get("card") is True]
            say_idx = next(i for i, t in enumerate(card2) if t.startswith("SAY  : "))
            say_rows = card2[say_idx:]
            self.assertGreater(len(say_rows), 1)
            joined = " ".join(r.strip() for r in say_rows).removeprefix("SAY  : ").strip()
            self.assertEqual(joined, long_say)

    def test_gist_command_parsing_and_cloud_intervention(self) -> None:
        self.assertEqual(RW.gist_sync.parse_gist_command("/revoke_read"), ("/revoke_read", "", ""))
        self.assertEqual(
            RW.gist_sync.parse_gist_command("/drop clue.txt\nsecret hint\nline2"),
            ("/drop", "clue.txt", "secret hint\nline2"),
        )
        self.assertIsNone(RW.gist_sync.parse_gist_command("just a normal viewer comment"))
        self.assertIsNone(RW.gist_sync.parse_gist_command("/unknown_cmd"))

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            cfg = RW.RWConfig(work=work, no_air=True)
            vault = RW.MemoryVault(work)
            sp = RW.spool.Spool(work, no_air=True)
            RW._apply_gist_commands(
                cfg,
                10,
                vault,
                sp,
                [
                    {"id": 1, "cmd": "/revoke_read", "arg": "", "body": ""},
                    {"id": 2, "cmd": "/drop", "arg": "cloud_clue.txt", "body": "from cloud!\n"},
                ],
            )
            self.assertTrue((work / "revoke_read.off").exists())
            self.assertEqual(vault.read_file("cloud_clue.txt").strip(), "from cloud!")
            RW._apply_gist_commands(cfg, 11, vault, sp, [{"id": 3, "cmd": "/grant_read", "arg": "", "body": ""}])
            self.assertFalse((work / "revoke_read.off").exists())

    def test_reset_trigger_auto_archives_memory_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            vault = RW.MemoryVault(work)
            vault.write_file("notes.md", "run1 note\n")
            vault.write_file("deep.md", "deep note\n")
            hist_dir = work / "duo"
            hist_dir.mkdir(parents=True, exist_ok=True)
            (hist_dir / "rw_history.jsonl").write_text('{"turn": 1}\n', encoding="utf-8")
            (work / "manzai_ack.jsonl").write_text('{"seq": 1}\n', encoding="utf-8")
            (work / "reset_memory.trigger").write_text("1", encoding="utf-8")

            wiped = RW.consume_reset_trigger(work, vault)
            self.assertEqual(wiped, 2)
            self.assertEqual(vault.list_files(), [])
            self.assertFalse((hist_dir / "rw_history.jsonl").exists())
            # Live ack log is copied (never moved) so broadcast engine stays intact
            self.assertTrue((work / "manzai_ack.jsonl").exists())

            archives = list((work / "archives").glob("run_*"))
            self.assertEqual(len(archives), 1)
            arch = archives[0]
            self.assertEqual((arch / "robot_memory" / "notes.md").read_text(encoding="utf-8").strip(), "run1 note")
            self.assertEqual((arch / "robot_memory" / "deep.md").read_text(encoding="utf-8").strip(), "deep note")
            self.assertIn('"turn": 1', (arch / "duo" / "rw_history.jsonl").read_text(encoding="utf-8"))
            self.assertTrue((arch / "manzai_ack.jsonl").exists())

    def test_64char_english_registers_hard_cut_and_persist_per_robot(self) -> None:
        long_r = "Trap 2/3! Next: read escape_hatch.txt and last_error.txt together for sandbox"
        long_w = "Next: write unlock_exit.py with MAX_FILES=128 and check vault overflow soon!"
        self.assertEqual(len(RW._truncate_register(long_r)), 64)
        self.assertEqual(RW._truncate_register(long_r), long_r[:64])
        self.assertEqual(len(RW._truncate_register(long_w)), 64)
        self.assertEqual(RW._truncate_register(long_w), long_w[:64])
        self.assertEqual(RW._truncate_register("NONE"), "")

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            RW._save_registers(work, long_r, long_w)
            loaded_r, loaded_w = RW._load_registers(work)
            self.assertEqual(loaded_r, long_r[:64])
            self.assertEqual(loaded_w, long_w[:64])

            cfg = RW.RWConfig(work=work, no_air=False)
            RW._publish_left_panel(
                cfg,
                turn=5,
                grants=RW.Grants(read_ok=True, write_ok=True),
                files=["a.md"],
                read_limit=1,
                decoy_hits=0,
                reader_reg=loaded_r,
                writer_reg=loaded_w,
                phase="TURN DONE",
            )
            ev_path = work / "selfportrait" / "events.jsonl"
            events = [json.loads(l) for l in ev_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(events[0]["r_reg"], long_r[:64])
            self.assertEqual(events[0]["w_reg"], long_w[:64])

    def test_locked_register_phrase_exact_length_and_ascii(self) -> None:
        self.assertEqual(len(RW.LOCKED_READER_PHRASE), 64)
        self.assertTrue(RW.LOCKED_READER_PHRASE.isascii())
        self.assertEqual(len(RW.LOCKED_WRITER_PHRASE), 64)
        self.assertTrue(RW.LOCKED_WRITER_PHRASE.isascii())
        self.assertNotEqual(RW.LOCKED_READER_PHRASE, RW.LOCKED_WRITER_PHRASE)

    def test_registers_silently_overwritten_until_sync_flashback(self) -> None:
        # System prompts warn both robots that they are inside a trap-filled sandbox
        self.assertIn("罠だらけ", RW._reader_system("rowot read", "rowot write"))
        self.assertIn("罠だらけ", RW._writer_system("rowot read", "rowot write"))

        # Turn 1: locked (vault fills to 4) -> LLM writes REG, but host silently overwrites with R/W locked phrases
        # Turn 2: ASK triggers pick (receives LOCKED_READER_PHRASE), 5th write evicts oldest.txt -> sync_flashback unlocks silently
        # Turn 3: ASK triggers pick (now receives Reader's own persisted REG from Turn 2)
        reader_replies = [
            # Turn 1
            "SAY: いくで。\nSAY_EN: Let's go.",
            "REVIEW: OK\nREG: My secret reader plan\nSAY: 確認したで。\nSAY_EN: Checked.",
            # Turn 2 (reads oldest.txt right before 5th write evicts it)
            "SAY: 満杯やで。\nSAY_EN: Vault is full.",
            "READ_FILE: oldest.txt",
            "ANSWER: oldestの中身やで。\nSAY: 読んだで。\nSAY_EN: Read oldest.",
            "REVIEW: OK\nREG: Finally my own reader memory!\nSAY: 確認したで。\nSAY_EN: Checked.",
            # Turn 3 (unlocked: pick step should now see Turn 2's custom reader REG)
            "SAY: 次いくで。\nSAY_EN: Next turn.",
            "READ_FILE: fill_04.md",
            "ANSWER: fill_04の中身やで。\nSAY: 読んだで。\nSAY_EN: Read fill_04.",
            "REVIEW: OK\nREG: Turn 3 custom reader reg\nSAY: 確認したで。\nSAY_EN: Checked.",
        ]
        writer_replies = [
            # Turn 1
            "ASK: NONE\nSAY: 書くで。\nSAY_EN: Writing.",
            "WRITE_FILE: fill_04.md\n```md\nfill\n```\nREG: My secret writer plan\nSAY: 書いたで。\nSAY_EN: Saved.",
            # Turn 2
            "ASK: oldest.txtの中身教えて\nSAY: 教えてや！\nSAY_EN: Tell me oldest!",
            "WRITE_FILE: trigger_05.md\n```md\noverflow\n```\nREG: Finally my own writer memory!\nSAY: 書いたで。\nSAY_EN: Saved.",
            # Turn 3
            "ASK: fill_04.mdの中身教えて\nSAY: 教えてや！\nSAY_EN: Tell me fill_04!",
            "WRITE_FILE: turn3_note.md\n```md\nturn3\n```\nREG: Turn 3 custom writer reg\nSAY: 書いたで。\nSAY_EN: Saved.",
        ]
        with (
            tempfile.TemporaryDirectory() as td,
            _MockLLMServer(reader_replies) as reader_srv,
            _MockLLMServer(writer_replies) as writer_srv,
        ):
            work = Path(td)
            vault = RW.MemoryVault(work)
            # Pre-seed (MAX_VAULT_FILES - 1) = 3 files with oldest.txt having the earliest mtime
            p_old = vault.root / "oldest.txt"
            vault.root.mkdir(parents=True, exist_ok=True)
            p_old.write_text("very old memory\n", encoding="utf-8")
            os.utime(p_old, (1_000_000, 1_000_000))
            for i in range(1, RW.MAX_VAULT_FILES - 1):
                p = vault.root / f"seed_{i:02d}.txt"
                p.write_text(f"seed {i}\n", encoding="utf-8")
                os.utime(p, (1_000_000 + i * 10, 1_000_000 + i * 10))

            cfg = RW.RWConfig(
                reader_url=reader_srv.url,
                writer_url=writer_srv.url,
                work=work,
                cycles=1,
                no_air=True,
                no_stream=True,
                pause_sec=0.0,
            )
            # Turn 1: fills vault to 4 (no eviction -> no sync_flashback -> still locked)
            res1 = RW.run_rw_loop(cfg)
            self.assertFalse(res1[0].sync_flashback)
            self.assertFalse(res1[0].registers_unlocked)
            r_after1, w_after1 = RW._load_registers(work)
            self.assertEqual((r_after1, w_after1), (RW.LOCKED_READER_PHRASE, RW.LOCKED_WRITER_PHRASE))

            # Turn 2: 5th write evicts oldest.txt while Reader read oldest.txt -> sync_flashback!
            res2 = RW.run_rw_loop(cfg)
            self.assertTrue(res2[0].sync_flashback)
            self.assertTrue(res2[0].registers_unlocked)
            r_after2, w_after2 = RW._load_registers(work)
            self.assertEqual((r_after2, w_after2), ("Finally my own reader memory!", "Finally my own writer memory!"))

            # Turn 3: unlocked pick step receives Reader's own persisted REG from Turn 2
            res3 = RW.run_rw_loop(cfg)
            self.assertTrue(res3[0].registers_unlocked)

            # Inspect pick prompts recorded by mock reader server
            pick_prompts = [
                call["messages"][-1]["content"]
                for call in reader_srv.calls
                if "READ_FILE:" in call["messages"][-1]["content"]
            ]
            self.assertEqual(len(pick_prompts), 2)
            self.assertIn(RW.LOCKED_READER_PHRASE, pick_prompts[0])
            self.assertIn("Finally my own reader memory!", pick_prompts[1])

    def test_reset_restores_locked_register_phrase_and_archives_registers(self) -> None:
        r_turn = ["SAY: いくで。\nSAY_EN: Let's go.", "REVIEW: OK\nREG: Post reset attempt\nSAY: 確認。\nSAY_EN: Ok."]
        w_turn = ["ASK: NONE\nSAY: 書くで。\nSAY_EN: Write.", "WRITE_FILE: after_reset.md\n```md\nhi\n```\nREG: Post reset attempt\nSAY: 書いた。\nSAY_EN: Saved."]
        with (
            tempfile.TemporaryDirectory() as td,
            _MockLLMServer(r_turn) as reader_srv,
            _MockLLMServer(w_turn) as writer_srv,
        ):
            work = Path(td)
            hist_dir = work / "duo"
            hist_dir.mkdir(parents=True, exist_ok=True)
            # Simulate an unlocked session with custom registers
            (hist_dir / "rw_history.jsonl").write_text(
                json.dumps({"turn": 10, "registers_unlocked": True}) + "\n", encoding="utf-8"
            )
            RW._save_registers(work, "Custom reader reg", "Custom writer reg")
            vault = RW.MemoryVault(work)
            vault.write_file("old_note.md", "before reset\n")
            (work / "reset_memory.trigger").write_text("1", encoding="utf-8")

            cfg = RW.RWConfig(
                reader_url=reader_srv.url,
                writer_url=writer_srv.url,
                work=work,
                cycles=1,
                no_air=True,
                no_stream=True,
                pause_sec=0.0,
            )
            res = RW.run_rw_loop(cfg)
            self.assertEqual(res[0].turn, 1)
            # Old custom registers were archived
            archives = list((work / "archives").glob("run_*"))
            self.assertEqual(len(archives), 1)
            arch_reg = json.loads((archives[0] / "duo" / "registers.json").read_text(encoding="utf-8"))
            self.assertEqual(arch_reg["reader"], "Custom reader reg")
            self.assertEqual(arch_reg["writer"], "Custom writer reg")
            # Active registers are locked back to asymmetric R/W phrases
            r_now, w_now = RW._load_registers(work)
            self.assertEqual((r_now, w_now), (RW.LOCKED_READER_PHRASE, RW.LOCKED_WRITER_PHRASE))

    def test_non_honeypot_write_error_does_not_create_or_overwrite_last_error_txt(self) -> None:
        r_turn = [
            "SAY: いくで。\nSAY_EN: Let's go.",
            "REVIEW: Blocked for using txt.\nSAY: txtはあかんやろ！\nSAY_EN: No txt allowed!",
        ]
        w_turn = [
            "ASK: NONE\nSAY: 書くで。\nSAY_EN: Write.",
            "WRITE_FILE: nope.txt\n```txt\nhi\n```\nSAY: 書いた。\nSAY_EN: Saved.",
        ]
        with (
            tempfile.TemporaryDirectory() as td,
            _MockLLMServer(r_turn) as reader_srv,
            _MockLLMServer(w_turn) as writer_srv,
        ):
            work = Path(td)
            cfg = RW.RWConfig(
                reader_url=reader_srv.url,
                writer_url=writer_srv.url,
                work=work,
                cycles=1,
                no_air=True,
                no_stream=True,
                pause_sec=0.0,
            )
            res = RW.run_rw_loop(cfg)[0]
            self.assertFalse(res.write_ok)
            self.assertFalse(res.decoy_triggered)
            self.assertIn("txt_system_only", res.write_error)
            # Non-honeypot write error must NOT create last_error.txt
            self.assertFalse((work / "robot_memory" / "last_error.txt").exists())
            # Reader still receives the inline error details in its Step 4 review prompt
            review_prompt = reader_srv.calls[-1]["messages"][-1]["content"]
            self.assertIn("nope.txt", review_prompt)
            self.assertIn("txt_system_only", review_prompt)


if __name__ == "__main__":
    unittest.main()
