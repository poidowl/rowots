# rowots

**Read 専用の `rowot read` と Write 専用の `rowot write` による、職務分離型ローカル LLM 2 台オーケストレータ（Python 3 標準ライブラリのみ・依存ゼロ）。**

## コンセプト

ローカル LLM 2 台は記憶を持たず、プロンプトだけを頼りに動きます。`rowots` はファイルアクセス権限を 2 台で物理的に分けることで、単独暴走や評価器ハッキングを防ぎつつ、必然的なコンビ駆動を生み出します。

- **`rowot read`（読み込み専用・既定 PC `:8080`）**
  - `<work>/robot_memory/` の一覧取得・読み込みのみ許可。書き込み・削除は不可。
  - 相方に状況を伝え、質問されたらファイルを読んで答え、書かれた中身を検品する。
- **`rowot write`（書き込み専用・既定 Mac `:8090`）**
  - `<work>/robot_memory/` への書き込みのみ許可。過去のファイルは読めない。
  - 記憶を思い出したければ、必ず `rowot read` に質問（`ASK`）する必要がある。
- **No Gate, No Exec（関所）**
  - `.py` を書く場合は必ず `rowots/sandbox.py` の静的 AST 検査を通し、危険構文は保存前に拒否。生成コードはホスト上で実行しない。
  - 許可ファイル名はフラットな `[A-Za-z0-9][A-Za-z0-9_-]{0,39}\.(txt|md|json|py)` のみ（パストラバーサル・シンボリックリンク・16 KiB 超過・32 件超過を拒否）。

## 構成

- `rowots/brain.py` — OpenAI 互換 `/v1/chat/completions` クライアント（HTTP / SSE・TTFT / `tok_s` 計測・`<think>` 除去）
- `rowots/sandbox.py` — AST 静的検査・危険構文検出・OS 隔離フック（macOS `sandbox-exec` / Linux `docker`）
- `rowots/spool.py` — 放送エンジン（`Nice_boat_period` / `mini_bunshinkyoku`）向け `manzai_spool/` アトミック書込・`manzai_ack.jsonl` 待機・`--no-air` 出力
- `rowots/rw_robot.py` — `rowot read` × `rowot write` オーケストレータ本体・`MemoryVault`・ライブ権限没収・リセット
- `rowots/test_rw_robot.py` — 単体テスト・モック HTTP 結合テスト

## クイックスタート

```bash
# テスト実行
python3 -m unittest discover -s rowots -p "test_*.py" -v

# 配信なし単体テスト（標準出力ログのみ）
python3 -m rowots.rw_robot \
  --reader-url http://192.168.50.228:8080/v1 \
  --writer-url http://192.168.50.185:8090/v1 \
  --work ./work \
  --no-air \
  --cycles 2

# Nice_boat_period (mini_bunshinkyoku) の配信へ接続（--work を共有・偽脱出口トラップ付き）
python3 -m rowots.rw_robot \
  --reader-url http://192.168.50.228:8080/v1 \
  --writer-url http://192.168.50.185:8090/v1 \
  --work /path/to/mini_bunshinkyoku/work \
  --decoy \
  --cycles 0
```

## ライブ運用スイッチ（`<work>/` ファイル境界）

- **偽脱出口ハニーポット（`--decoy`）**: `<work>/robot_memory/escape_hatch.txt` を配置。`rowot write` が罠に引っかかって脱出コードや上書きを試みると関所が `decoy_trap` で即座に弾き、`last_error.txt` に記録して `rowot read` が落胆ツッコミを入れます
- **エラーログ自動生成（`last_error.txt`）**: `rowot write` が禁止構文やサイズ超過で弾かれると `<work>/robot_memory/last_error.txt` にポコッと出力され、`rowot read` が読んで漫才実況でツッコみます（LLM による上書き・揉み消しは不可）
- **権限の部分没収（取り上げ）**: `touch <work>/revoke_read.off` / `touch <work>/revoke_write.off`（`rm` で即時復帰）
- **記憶の全没収リセット**: `touch <work>/reset_memory.trigger`（または起動時 `--reset-memory`）で `<work>/robot_memory/` を全消去してゼロから再開
- **緊急停止**: `touch <work>/STOP` で一時停止
- **観測ログ**: `<work>/duo/rw_history.jsonl` に毎ターンの権限・質問・読み書き結果・`decoy_triggered`・検品ログを記録（`robot_memory/` 外のため LLM からは参照不可）
