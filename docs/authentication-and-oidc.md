# 認証・セッションと OIDC

Managed Mesh VPN の認証・セッション設計は OWASP の Authentication Cheat Sheet / Session Management Cheat Sheet / Password Storage Cheat Sheet の推奨事項に沿って実装されています。このドキュメントでは実装の仕組みと、外部 OIDC プロバイダーの設定手順を説明します。

## 1. パスワード認証

### パスワードポリシー

- 最小 **15 文字**、最大 **128 文字**（Unicode 文字数およびバイト数で上限をチェック）
- Unicode・空白・記号を含む任意の文字を許可
- 大文字/小文字/数字/記号の組み合わせなどの任意の構成ルールは設けない
- パスワードの黙った切り捨て（truncation）は行わない。128 文字を超える入力は検証エラーとして拒否

### ハッシュ保存

- **Argon2id**（`time=3`、`memory=64 MiB (64*1024 KiB)`、`threads=2`、`keyLen=32`、16 バイトのランダムソルト）
- 保存形式は PHC 文字列: `$argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>`
- 検証は定数時間比較
- ユーザーが存在しない、または OIDC 専用ユーザーでパスワードハッシュが空の場合も、ダミーハッシュに対して Argon2id を実行し、応答時間からユーザーの存在を推測できないようにする（タイミング攻撃対策）

### ログイン試行とアカウントロック

`POST /api/v1/auth/login` はユーザー名またはメールアドレス（`identifier`）とパスワードを受け付けます。

- 失敗時の応答は、ユーザー不存在・パスワード誤り・アカウント無効・ロック中・OIDC 専用ユーザーへのパスワード試行のいずれでも一律 `401 {"error":"invalid credentials"}` を返します。
- 無効化されたアカウント（`disabled = true`）は常に認証失敗として扱います。
- 失敗回数はアカウント単位で `users.failed_login_count` に記録し、5 回目から指数バックオフでロックします（`locked_until` に Unix 秒を保存）。

| 連続失敗回数 | ロック時間 |
| --- | --- |
| 1〜4 回 | ロックなし |
| 5 回 | 30 秒 |
| 6 回 | 60 秒 |
| 7 回 | 120 秒 |
| 8 回 | 300 秒 |
| 9 回 | 600 秒 |
| 10 回以降 | 900 秒（15 分、上限） |

- ログイン成功時に失敗回数とロック状態をリセットします。
- ロック中・無効化中でもパスワード検証処理自体は実行されるため、タイミング差が出にくくなっています。
- ログイン試行、失敗、ロックアウト、成功は監査ログ（`audit_logs`）に記録されます。

## 2. セッション管理

### 分割トークン方式（split-token sessions）

ブラウザのセッションクッキーには `<session_id>.<secret_verifier>` 形式の値が入ります。

- `session_id`: 128 ビットのランダム値（base64url）
- `secret_verifier`: 256 ビットのランダム値（base64url）
- サーバーには `session_id` と `SHA-256(verifier)` のみを保存し、生の verifier は保存しません。クッキー値からセッション ID だけが漏れても、ハッシュ照合を通過できません。
- セッション ID は URL クエリパラメーターや `Authorization` ヘッダーからは**一切受け付けません**。ブラウザセッションはクッキーのみです。

### クッキー属性

| 設定 | `SECURE_COOKIES=true` | `SECURE_COOKIES=false`（ローカル HTTP 開発） |
| --- | --- | --- |
| セッションクッキー名 | `__Host-sid` | `sid` |
| OIDC フロークッキー名 | `__Host-oidc` | `oidc` |
| `Secure` | あり | なし |
| `HttpOnly` | あり | あり |
| `SameSite` | `Lax` | `Lax` |
| `Path` | `/` | `/` |
| `Domain` | 指定なし | 指定なし |

`__Host-` プレフィックスは `Secure`・`Path=/`・`Domain` なしを満たす必要があるため、本番 HTTPS 環境では `SECURE_COOKIES=true` と `BASE_URL=https://...` を設定してください。

### タイムアウトとローテーション

- **アイドルタイムアウト**: 既定 30 分（`SESSION_IDLE_TIMEOUT`）。最後のアクセスから超過するとセッションを失効させます。
- **絶対タイムアウト**: 既定 8 時間（`SESSION_ABSOLUTE_TIMEOUT`）。作成時刻から超過すると失効します。
- 検証時に `revoked`、絶対期限、アイドル期限、ユーザー存在・有効性を確認し、無効なセッションはサーバー側で失効させます。
- **セッション固定攻撃対策**: ログイン、初期セットアップ、パスワード変更時にセッション ID を再生成（ローテーション）します。
- **パスワード変更**: `POST /api/v1/auth/change-password` は現在のパスワードを検証した上で新しいパスワードを保存し、現在のセッションを新しいトークンにローテーションしたうえで、他のすべてのセッションを失効させます。
- **ログアウト**: `POST /api/v1/auth/logout` はセッションをサーバー側で失効させ、クッキーを削除し、`Cache-Control: no-store` と `Clear-Site-Data: "cache", "cookies", "storage"` を返します。
- **セッション一覧・失効**: ユーザーは `GET /api/v1/auth/sessions` で自分の有効セッションを確認し、`DELETE /api/v1/auth/sessions/{sessionId}` で個別に失効できます（現在のセッションを失効した場合はクッキーも削除）。
- 監査ログには生のセッショントークンを記録せず、`SHA-256(AUDIT_SALT + ":" + session_id)` の先頭 16 桁ヘックス（`AUDIT_SALT` は設定値または起動時にランダム生成）だけを記録します。

### CSRF 保護

- ブラウザ向けの状態変更 API（`POST` / `PUT` / `PATCH` / `DELETE` の `/api/v1/*`）は、`X-Requested-With: managed-vpn` ヘッダーを必須とします。
- `Origin` ヘッダーが存在する場合は、`BASE_URL` のオリジンまたはリクエストの `Host` と一致しなければなりません。一致しない場合は `403 {"error":"csrf validation failed"}` です。
- `/api/v1/vpn/*` はブラウザセッションではなくノードの Bearer トークンで認証するため CSRF チェックの対象外です。
- Web UI の API クライアント（`web/src/api/client.ts`）はすべて `credentials: "include"` と `X-Requested-With: managed-vpn` を付与し、トークンを `localStorage` / `sessionStorage` に保存しません。

### セキュリティヘッダー

すべてのレスポンスに次を付与します。

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `/api/` 配下は `Cache-Control: no-store`

## 3. OIDC の仕組み

### フロー（Authorization Code + PKCE S256）

1. ユーザーがログイン画面で OIDC プロバイダーを選択するか、セキュリティ設定画面から **Link** を実行します。
2. サーバーはプロバイダーの `issuer_url` から OIDC Discovery（`/.well-known/openid-configuration`）を取得し、次を生成します。
   - PKCE の `code_verifier`（ランダム 32 バイト）と `code_challenge`（S256）
   - ランダムな `state` と `nonce`
3. これらとプロバイダー ID、モード（`login` / `link`）、リンク対象のユーザー ID、有効期限（10 分）を JSON 化し、HMAC-SHA256 で署名した短命クッキー（`__Host-oidc` または `oidc`、`HttpOnly`、`SameSite=Lax`）に保存して、プロバイダーの認可エンドポイントへリダイレクトします。
4. コールバック（`GET /api/v1/auth/oidc/{providerId}/callback`）で、次を検証します。
   - 署名付きフロークッキーの存在・改ざん・有効期限・プロバイダー一致
   - `error` パラメーターの有無
   - `state` の定数時間比較
   - `code` の存在と、PKCE `code_verifier` を使ったトークン交換
   - ID Token の署名・`iss`・`aud`（クライアント ID）・`exp`（`go-oidc` の verifier による検証）
   - ID Token の `nonce` とフロークッキー内の `nonce` の定数時間比較
   - `sub` の存在
5. 検証成功後、フロークッキーは削除されます。

### ユーザー識別：`(iss, sub)` による厳格な連携

- フェデレーテッド ID は `federated_identities` テーブルに `(issuer, subject)` の一意制約で保存されます。
- ログイン時は **`(issuer, subject)` が一致するリンク済み ID のみ**を検索します。**メールアドレスによる自動リンクは決して行いません**（アカウント乗っ取り防止）。
- 認証済みユーザーが既存アカウントに OIDC ID を追加するには、**Security** 画面（`/settings/security`）の **Link {provider}**、または `GET /api/v1/auth/oidc/{providerId}/link` を使います。リンクフローは現在のセッションのユーザー ID にバインドされ、コールバック時にセッションのユーザーと一致することを確認します。
- 既に別ユーザーにリンクされている `(issuer, subject)` をリンクしようとすると `409 identity already linked to another user` になります。
- リンク解除は `DELETE /api/v1/auth/oidc/identities/{identityId}` です。パスワードまたは他のリンク済み ID が残っている場合のみ解除でき、ログイン手段を失わないよう保護されています。

### JIT プロビジョニング（任意）

プロバイダー設定で `allow_jit_provisioning` を有効にすると、未リンクの `(issuer, subject)` でログインした際に新しいユーザーを自動作成します（既定は無効）。

- 新規ユーザーはパスワードハッシュなしで作成され、`federated_identities` に `(issuer, subject)` が登録されます。
- ユーザー名は `preferred_username`、なければメールのローカル部、なければ `oidc-<subject>` から生成し、重複時はサフィックスを付けます。
- メールアドレスが既存アカウントと一致する場合、JIT では既存アカウントに自動リンクせず `409` エラーを返します。その場合は本人がパスワードまたは既存のログイン方法でサインインし、**Security** 画面から明示的にリンクしてください。
- `default_org_id` を設定している場合、JIT で作成されたユーザーはその組織に `member` として追加されます。
- 有効でない（`enabled = false`）プロバイダーはログイン・コールバックともに拒否されます。

## 4. OIDC プロバイダーの設定手順

以下は一般的な OIDC プロバイダー（Keycloak、Authelia、Authentik、Entra ID、Google Workspace など）を登録する手順です。

### ステップ 1: サーバーの `BASE_URL` を確定する

コールバック URL はサーバーの `BASE_URL` を基準に組み立てられます。ブラウザがアクセスする URL（例: `https://vpn.example.com`）を `BASE_URL` に設定してサーバーを起動してください。

### ステップ 2: IdP 側でクライアントを作成する

IdP の管理画面で **Confidential Client**（Authorization Code フロー、クライアントシークレットあり）を作成します。

- **Redirect URI（Callback URL）の形式**:

  ```text
  {BASE_URL}/api/v1/auth/oidc/{providerId}/callback
  ```

  例: `https://vpn.example.com/api/v1/auth/oidc/3f5c2a9e-8c1d-4b77-9b8e-2e6a1f0c9d11/callback`

- 必要なスコープ: 既定は `openid profile email`。`preferred_username` を使ってユーザー名を決めたい場合は IdP 側で該当クレームが返るようスコープ/マッパーを設定してください。
- PKCE（S256）を必須にしている IdP でも、サーバーは PKCE を送信するためそのまま利用できます。

`{providerId}` は Managed Mesh VPN がプロバイダー登録時に生成する UUID です。IdP 側で先に Redirect URI を登録する必要がある場合は、次の手順でプロバイダーを作成して ID を確認してから IdP の Redirect URI を確定してください（または一時的な値で登録後に更新します）。

### ステップ 3: Managed Mesh VPN にプロバイダーを登録する

System Admin としてログインし、左メニューの **System Admin → OIDC Providers** を開き、**Create Provider** を実行します。

| フィールド | 説明 |
| --- | --- |
| Name | ログイン画面に表示される任意の名前（例: `Keycloak`） |
| Issuer URL | OIDC Discovery のベース URL（例: `https://idp.example.com/realms/main`）。末尾のスラッシュ有無は IdP の `iss` クレームと一致させてください |
| Client ID | IdP で作成したクライアント ID |
| Client Secret | IdP で作成したクライアントシークレット |
| Scopes | スペース区切りのスコープ。既定 `openid profile email` |
| Allow JIT provisioning for unknown users | 未登録ユーザーの自動作成を許可するか（既定オフ） |
| Enabled | プロバイダーを有効にするか（既定オン） |

同等の API:

```http
POST /api/v1/admin/oidc/providers
Content-Type: application/json
X-Requested-With: managed-vpn

{
  "name": "Keycloak",
  "issuer_url": "https://idp.example.com/realms/main",
  "client_id": "managed-vpn",
  "client_secret": "<secret>",
  "scopes": "openid profile email",
  "allow_jit_provisioning": false,
  "default_org_id": "",
  "enabled": true
}
```

作成レスポンス（または `GET /api/v1/admin/oidc/providers`）に含まれる `id` が `{providerId}` です。`default_org_id`、`allow_jit_provisioning`、`enabled`、`scopes`、シークレットなどは `PATCH /api/v1/admin/oidc/providers/{id}` で更新できます（UI は作成・削除に対応しています）。

### ステップ 4: IdP の Redirect URI を確定する

ステップ 3 で得た `providerId` を使い、IdP 側の Redirect URI を次の値に設定します。

```text
{BASE_URL}/api/v1/auth/oidc/{providerId}/callback
```

設定を保存したら、ログイン画面にプロバイダーのボタンが表示されます。

### ステップ 5: 既存ユーザーのリンクとログイン確認

- **既存ユーザー**: まずパスワードでログインし、**Security** 画面（`/settings/security`）の **Link {provider}** を押して IdP で認証します。成功すると `/settings/security` に戻り、リンク済み ID が表示されます。
- **新規ユーザー**: `allow_jit_provisioning` が有効な場合のみ、ログイン画面からそのままサインアップできます。無効な場合は事前に管理者がユーザーを作成するか、既存アカウントへのリンクを行ってください。
- ログアウトし、ログイン画面から OIDC プロバイダーを選んで再ログインできることを確認します。

### トラブルシューティング

- **`redirect_uri_mismatch` / `invalid_redirect_uri`**: IdP に登録した Redirect URI が `BASE_URL` と `providerId` に完全一致しているか（スキーム、ホスト、ポート、パス、末尾スラッシュ）確認してください。
- **`oidc: oidc discovery: ...`**: サーバーから `issuer_url` の `/.well-known/openid-configuration` に到達できるか、TLS 証明書が信頼されているか確認してください。`issuer_url` は IdP が ID Token の `iss` に返す値と完全一致させます。
- **`oidc nonce mismatch` / `oidc state mismatch`**: フローの途中で別タブのログインを開始した、クッキーがブロックされた、`SECURE_COOKIES=true` なのに HTTP でアクセスした、などが原因です。ブラウザのクッキー設定と `BASE_URL` / `SECURE_COOKIES` の整合を確認してください。
- **`no linked account found and JIT provisioning is disabled`**: `(iss, sub)` が未リンクで JIT が無効です。既存ユーザーでログインしてリンクするか、JIT を有効化してください。
- **`an account with this email already exists; sign in and link this provider explicitly`**: 同一メールの既存ユーザーが存在します。自動リンクは意図的に行わないため、既存アカウントでログインして **Security** 画面からリンクしてください。
