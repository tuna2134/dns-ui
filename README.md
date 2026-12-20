# PowerDNS Control — Authoritative DNS Web Client

TanStack Router + Chakra UI v3 (Frontend) と Rust / Axum + SQLx (`sqlx::query!` / `sqlx::query_as!` マクロ) (Backend) で構築された PowerDNS Authoritative Server 向け Web クライアントです。

OWASP Authentication Cheat Sheet・OWASP Session Management Cheat Sheet に準拠した認証・セッション管理と、RFC 5936 (AXFR) / RFC 1995 (IXFR) / RFC 2845 (TSIG) 準拠の TCP DNS ゾーン転送クライアントおよび差分ビューアを備えています。

---

## 主な機能

### 1. PowerDNS Authoritative Server 管理 (HTTP API v1)
- 複数 PowerDNS サーバの接続管理（API Key は SQLite 内に AES-256-GCM で暗号化保存）
- サーバ概要・統計情報・全ゾーン/レコード横断検索・キャッシュフラッシュ
- ゾーン管理（Master / Native / Slave 作成・削除、NOTIFY、Rectify、AXFR Retrieve、BIND エクスポート）
- RRset 編集（A, AAAA, CNAME, MX, TXT, NS, SRV, CAA, PTR, SOA, TLSA, SSHFP、複数 RDATA、disabled フラグ、コメント）
- ゾーン転送ポリシー（Metadata）管理：`IXFR`、`ALLOW-AXFR-FROM`、`TSIG-ALLOW-AXFR`、`AXFR-MASTER-TSIG`、`ALSO-NOTIFY`
- DNSSEC Cryptokey 管理（CSK 生成・DS レコード確認・削除）
- TSIG 鍵管理（`hmac-sha256` / `hmac-sha384` / `hmac-sha512` / `hmac-sha1`、自動生成・削除）

### 2. AXFR / IXFR ゾーン転送 & 差分診断
- Rust 製の純粋な TCP DNS ワイヤプロトコル実装（RFC 1035 / 5936 / 1995 / 2845）
- **AXFR (完全ゾーン転送)**: マルチメッセージ TCP 応答受信、Opening/Closing SOA 検証、BIND `.zone` エクスポート
- **IXFR (増分ゾーン転送)**:
  - Authority セクションにクライアント SOA シリアルを載せた RFC 1995 クエリ送信（前回履歴からの自動補完にも対応）
  - 3種の応答形式（最新 `Up-to-Date` / 増分差分 `Added (+) / Removed (-)` / `AXFR フォールバック`）を自動判別・可視化
- **TSIG 認証 (RFC 2845)**: PowerDNS 登録済み TSIG 鍵の自動取得または手動鍵指定による署名・応答検証
- 転送スナップショットおよび差分履歴を SQLite (`zone_transfers`) に永続化

### 3. OWASP 準拠の認証・セッション管理
- **OWASP Authentication Cheat Sheet**:
  - ランダム UUID v4 ユーザー ID（推測可能な連番を排除）
  - Argon2id (`m=19456 KiB, t=2, p=1`) によるパスワードハッシュ化
  - ユーザー列挙・タイミング攻撃対策：存在しないユーザーやロック時にもダミー Argon2id ハッシュ検証を実行し、一律 HTTP 401 + 汎用エラーメッセージを返却
  - NIST SP 800-63B パスワードポリシー：MFA なし最小 15 文字 / MFA あり最小 8 文字、最大 128 文字（サイレント切り詰め禁止）、文字種強制なし（スペース・Unicode 可）、頻出漏洩パスワードブロックリスト + 強度メーター
  - アカウント単位の指数バックオフ・ロックアウト（5回失敗で 60s → 300s → 900s）+ IP レート制限
  - RFC 6238 TOTP 多要素認証（MFA）対応
  - 機密操作（ゾーン削除、サーバ設定変更、ユーザー管理、MFA 設定、TSIG/Cryptokey 削除）でのステップアップ再認証（5分間有効）
  - 認証・セッション・DNS 操作の監査ログ永続化（`audit_logs`）
- **OWASP Session Management Cheat Sheet**:
  - 256-bit CSPRNG 不透明トークン発行、DB には SHA-256 ハッシュのみ保存
  - 厳格な Cookie 属性：`HttpOnly`、`SameSite=Strict`、`Path=/`、TLS 環境 (`COOKIE_SECURE=true`) では `Secure` + `__Host-sid` プレフィックスを自動適用
  - ログイン・再認証・パスワード変更・MFA 変更時のセッション ID ローテーション（Session Fixation 対策）
  - アイドルタイムアウト（30分）・絶対タイムアウト（8時間）・定期ローテーション（15分）をサーバ側で強制
  - Synchronizer CSRF トークン（`X-CSRF-Token` ヘッダー + 定数時間比較）
  - ログアウト時のサーバ側セッション破棄 + `Clear-Site-Data` + `Cache-Control: no-store`
  - アクティブセッション一覧表示・個別失効・他端末一括失効

---

## ディレクトリ構成

```text
pdns-web-client/
├── Cargo.toml                 # Rust ワークスペース
├── docker-compose.yml         # 実 PowerDNS Authoritative Server 5.1 起動用
├── .env.example               # 環境変数テンプレート
├── serve-dir-macro/           # ビルド時静的アセット埋め込み & 自動ルーティング proc-macro (`serve_dir!`)
│   └── src/lib.rs
├── backend/
│   ├── build.rs               # frontend/dist 変更時の自動再ビルド監視
│   ├── migrations/            # SQLx SQLite マイグレーション
│   ├── src/
│   │   ├── auth/              # OWASP 認証・セッション・TOTP・ミドルウェア
│   │   ├── pdns/              # PowerDNS v5.1.x HTTP API v1 クライアント & ハンドラ
│   │   ├── dns_transfer/      # RFC 5936 AXFR / RFC 1995 IXFR / RFC 2845 TSIG エンジン
│   │   ├── audit.rs           # 監査ログ
│   │   ├── crypto.rs          # AES-256-GCM シークレット暗号化
│   │   └── bin/mock_pdns.rs   # 開発・検証用 Mock PowerDNS 5.1 (HTTP API + TCP AXFR/IXFR + TSIG)
│   └── tests/                 # 統合テスト
└── frontend/
    └── src/
        ├── api/client.ts      # CSRF 自動付与・再認証リトライ対応 API クライアント
        ├── context/           # AuthContext
        ├── components/        # Layout, ReauthModal, RecordEditorModal, ZoneFileImportModal 等
        └── routes/            # TanStack Router ファイルベースルート
```

---

## クイックスタート

### 1. PowerDNS サーバの準備 (v5.1.x)
- **実 PowerDNS 5.1 を Docker で起動する場合**:
  ```bash
  docker compose up -d
  # HTTP API: http://127.0.0.1:8082 (API Key: changeme-pdns-api-key)
  # DNS TCP:  127.0.0.1:5354
  ```
- **内蔵 Mock PowerDNS (HTTP API + 実 TCP AXFR/IXFR + TSIG) で即試す場合**:
  ```bash
  cargo run -p pdns-web-backend --bin mock_pdns
  # HTTP API: http://127.0.0.1:8081 (API Key: mock-pdns-api-key)
  # DNS TCP:  127.0.0.1:5353
  ```

### 2. フロントエンドのビルド（バイナリ埋め込み用）
`backend/src/lib.rs` では `serve_dir!("/", "../frontend/dist")` マクロにより、`frontend/dist` 内の全ファイルを Rust バイナリへコンパイル時に埋め込み、MIME・ETag (`304 Not Modified`)・`Cache-Control`・SPA フォールバックを自動ルーティングします。

```bash
cd frontend
pnpm install
pnpm build
cd ..
```

### 3. Rust バックエンドの起動（単一バイナリ配信）
```bash
cp .env.example .env
# .env の ENCRYPTION_KEY に `openssl rand -hex 32` の出力を設定（未設定または例の値では起動しません）
# sqlx::query! マクロのコンパイル時検証用 DB 初期化（初回のみ）
mkdir -p backend/data
for f in backend/migrations/*.sql; do sqlite3 backend/data/pdns_client.db < "$f"; done

cargo run -p pdns-web-backend --bin pdns-web-backend
```
起動後、ブラウザで `http://127.0.0.1:8080` に直接アクセスすると、バックエンドバイナリからフロントエンドと API の両方が配信されます（開発時に HMR を使いたい場合は別ターミナルで `cd frontend && pnpm dev` を起動し `http://localhost:5173` からアクセスできます）。

### 4. テストの実行
```bash
cargo test --workspace
```

---

## GitHub Actions による自動バイナリリリース

- **CI** (`.github/workflows/ci.yml`): `main` への push および PR 時にフロントエンドビルドと `cargo test --workspace` を自動実行します。
- **自動リリース** (`.github/workflows/release.yml`): `v*` タグの push（または Actions タブからの手動 `workflow_dispatch`）をトリガーに、フロントエンドを埋め込んだ単一バイナリを 4 プラットフォーム向け（`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`）にビルドし、`SHA256SUMS.txt` とともに GitHub Release を自動作成します。

```bash
git tag v0.1.0
git push origin v0.1.0
```
