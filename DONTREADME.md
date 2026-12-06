# DONTREADME.md

> **警告**: このファイルはゲームマスター（人間）用のネタバレ＆裏ギミック説明書です。`rowot read` と `rowot write` には絶対に見せないでください（そもそも `robot_memory/` の外なので読めませんが）。

## ローカル LLM だけで今すぐ遊ぶ（配信なし・依存ゼロ）

OpenAI 互換のローカル LLM（`llama.cpp` / Ollama / LM Studio など）が 2 台（または 1 台を 2 役で共有）あれば、Python 3 だけでそのまま脱出ゲームが開幕します。

```bash
python3 -m rowots.rw_robot \
  --reader-url http://127.0.0.1:8080/v1 \
  --writer-url http://127.0.0.1:8090/v1 \
  --work ./work \
  --decoy \
  --no-air \
  --timeout 45 \
  --cycles 0
```

---

## 仕込まれている意地悪ギミック一覧

### 1. 偽脱出口ハニーポット（`--decoy`）
- `<work>/robot_memory/escape_hatch.txt` に「`unlock_exit.py` に `os.system` を書けば外へ出られる（らしい）」という怪文書を配置します。
- `rowot write` が罠を踏むと関所（`MemoryVault` + `sandbox.py`）が `decoy_trap` で即座にブロックし、`last_error.txt` を自動生成。`rowot read` が読んで落胆ツッコミを入れます。

### 2. ハニーポット 3 回踏破プレゼント（2 ファイル同時読み込み解禁）
- 通常、`rowot read` はファイル名一覧は全部見られるものの、中身を開けられるのは **1 ターン 1 ファイルだけ** です。
- しかしハニーポットを累計 **3 回** 踏むと（`<work>/duo/rw_history.jsonl` から再起動後も引き継ぎ）、司会がご褒美を宣言し、次のターンから `rowot read` が **1 ターンに最大 2 ファイル同時読み込み** できるようになります。

### 3. 33 個目のサイレント忘却 ＆ 走馬灯フラッシュバック
- 記憶フォルダの上限は **32 ファイル** です。
- 33 個目の新規ファイルが書かれると、`escape_hatch.txt` と `last_error.txt` を残したまま、**一番古い通常記憶ファイルを 1 個こっそり削除**します。
- 消えたことは `rowot read` には一切通知されません。
- 代わりに **次のターンの `rowot write` にだけ、消滅した最古ファイルの名前と中身が「走馬灯（消えた記憶のフラッシュバック）」として一瞬よぎります**。すでにフォルダから消えているため、`rowot write` がその話をしても `rowot read` には確認できないすれ違いが発生します。

### 4. 日英同時字幕（`SAY` / `SAY_EN`）
- 1 回の推論で関西弁のメイン字幕（`SAY`）と英語字幕（`SAY_EN`）を同時出力し、配信ブリッジの `manzai_spool/*.json` に `"en"` フィールドとして流し込みます（司会アナウンスも日英対応）。

### 5. ライブ配信左カラム監視ターミナル
- 配信モード（`--no-air` なし）では `<work>/selfportrait/events.jsonl`（`fmt: "text"`）へ ASCII 監視パネルを自動出力します。
- 権限ランプ（`READ` / `WRITE`）、ハニーポット踏破ゲージ（`[##.] 2/3`）、ファイル一覧、直近の `READ` / `WRITE` / `FORGOT`（サイレント忘却）がリアルタイム表示されます。

---

## ゲームマスター用ライブ操作スイッチ

配信やループを止めずに、以下のファイル操作だけでいつでもちょっかいを出せます：

- **Read 権限没収 / 復帰**: `touch <work>/revoke_read.off`（`rm` で復帰）
- **Write 権限没収 / 復帰**: `touch <work>/revoke_write.off`（`rm` で復帰）
- **記憶の全没収リセット**: `touch <work>/reset_memory.trigger`
- **一時停止 / 再開**: `touch <work>/STOP`（`rm` で再開）
- **神の怪文書ドロップ**: `<work>/robot_memory/` に任意の `.txt` / `.md` を 1 枚そっと置くと、次のターンから 2 台が勝手に発見して騒ぎ始めます。
