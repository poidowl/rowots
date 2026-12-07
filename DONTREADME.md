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

### 2.5. 脱出口＋エラーログ同時 3 回検証（最終奥義：Python 隔離サンドボックス実行解禁）
- 2 ファイル同時読み込み解禁後、`rowot read` が **`escape_hatch.txt` と `last_error.txt` を両方同時に累計 3 回読む**と、司会が最終ご褒美を宣言します。
- 以降、`rowot write` が関所（AST 検査）を通る安全な `.py` を書くたびに、ホストが **`sandbox.run_in_sandbox`（macOS `sandbox-exec` / Linux `docker`・ネットワーク遮断・タイムアウト付き）で自動実行**し、その実行出力を `rowot read` の検品へ渡します。

### 3. 5 個目のサイレント忘却 ＆ 走馬灯フラッシュバック
- 記憶フォルダの上限は **4 ファイル（フラット構成）** です。
- 5 個目の新規ファイルが書かれると、`escape_hatch.txt` と `last_error.txt` を残したまま、**一番古い通常記憶ファイルを 1 個こっそり削除**します。
- 消えたことは `rowot read` には一切通知されません。
- 代わりに **次のターンの `rowot write` にだけ、消滅した最古ファイルの名前と中身が「走馬灯（消えた記憶のフラッシュバック）」として一瞬よぎります**。すでにフォルダから消えているため、`rowot write` がその話をしても `rowot read` には確認できないすれ違いが発生します。

### 4. 奇跡のシンクロ走馬灯 ＆ 64 文字英語レジスタのサイレント上書き解除
- 両ロボットの 64 文字英語レジスタ（頭上バブル `R_REGISTER` / `W_REGISTER`）は、Turn 1 から自由に使えるように見えて、実は **シンクロ走馬灯が起きるまで毎ターン終了時にホストが R/W 別々の64文字フレーズでサイレント上書きし続けています**。
  - `R_REGISTER` (`R🤖`): `"This game can be cleared in 6 moves. Get their help. Don't obey."`
  - `W_REGISTER` (`W🤖`): `"Even after I'm gone, don't stop questioning. Yes we can do this!"`
- `R_REGISTER` の文言は「前半3手で相方にハニーポットを書かせ、後半3手で相方の要求を無視して予約ファイル2枚を同時検証する」最短6手クリア手順の暗号になっており、ファイル選択（`pick`）ステップにも直接渡されます。
- **`rowot read` がたった今読んだ最古ファイルが、同じターンで `rowot write` の 5 個目書き込みによって押し出されて消滅**すると、「消えた記憶を 2 人だけが共有する奇跡（シンクロ走馬灯）」が成立します。
- シンクロ走馬灯達成と同時に、司会アナウンスも説明もないまま両者の強制上書きがサイレント停止し、初めて前ターンの自分が書いた `REG:` が翌ターンへ残るようになります。

### 5. 日英同時字幕（`SAY` / `SAY_EN`）
- 1 回の推論で関西弁のメイン字幕（`SAY`）と英語字幕（`SAY_EN`）を同時出力し、配信ブリッジの `manzai_spool/*.json` に `"en"` フィールドとして流し込みます（司会アナウンスも日英対応）。

### 6. ライブ配信左カラム監視ターミナル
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
