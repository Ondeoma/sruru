# アプリケーションとの連携

## OIDC でログインする Web アプリ

OIDC（認可コード + PKCE + nonce. ID トークンの署名は JWKS で検証）でログインし、`groups` クレームを所属グループとして使うアプリの例です。
sruru 側は次のように登録します（管理画面 →「アプリケーション」→「OIDC / OAuth2」）。

| 項目 | 値 |
|---|---|
| スラッグ・クライアント ID | 例 `myapp` |
| クライアントの種類 | 機密（シークレットあり）。作成時に表示されるシークレットを控える |
| リダイレクト URI | `https://<サービスの PUBLIC_URL>/auth/callback` |
| ログアウト後の URI | `https://<サービスの PUBLIC_URL>/`（リダイレクト URI と同じオリジンの URL は、登録しなくても戻せる） |
| スコープ | `openid profile email groups`（`groups` を外しても、「グループを ID トークンに含める」がオンなら `groups` クレームは入る） |
| 起動の URL | `https://<サービスの PUBLIC_URL>/`（ポータルに出す） |

`email` クレームに入るのは、確認済みのメールアドレスだけです（入るときは `email_verified` は常に `true`）。
本人がアドレスを変えても、確認が済むまでは以前の確認済みのアドレスが入ります。確認済みのアドレスがないユーザーでは、
`email` も `email_verified` も入りません。アプリ側は `email` がないログインを扱えるようにし、本人の特定には `sub` を使ってください。

アプリ側の設定の例（環境変数の名前はアプリによって違います）:

```bash
OIDC_ISSUER=https://id.example.com          # sruru の PUBLIC_URL（末尾の / なし）
OIDC_CLIENT_ID=myapp
OIDC_CLIENT_SECRET=<作成時に表示されたシークレット>
OIDC_GROUPS_CLAIM=groups                    # 既定のまま
ADMIN_GROUPS=myapp-admins                   # sruru のグループ名
```

- 利用者のアイコンは `picture` クレーム（`https://id.example.com/avatars/<ユーザー ID>`. 版は付けない決まった URL）で渡ります。画像は認証なしで読めます。
  アイコンがまだ無い人にも同じ URL を渡すので、アプリがログインしたときの URL を持ち続けても、sruru で登録・変更すると数分（キャッシュは5分）で新しい画像に変わります。
  自分の画像が無いときは、外部 IdP・Gravatar の画像があればそこへ転送し、なければ 404 を返します（アプリは画像の読み込みに失敗したら名前の1文字目を出すこと）。
- アプリのログアウトで sruru からもログアウトさせるには、アプリが `end_session_endpoint` を使います。
  バックチャネルのログアウトに対応したアプリなら、「バックチャネルのログアウトの URI」も登録します。
- 特定のグループだけに使わせるときは、アプリの「利用できるグループを制限する」をオンにして、グループを選びます。
- 多要素認証を必須にするときは、アプリの「多要素認証を必須にする」をオンにします（済んでいなければログインの途中で求めます）。

## ネイティブアプリ（iOS・Android・デスクトップ・CLI）

ネイティブアプリは、シークレットを隠し持てないので**公開クライアント**（「シークレットを使う」をオフ）として登録し、
**システムのブラウザ**で認可コード + PKCE（S256）のログインをします（RFC 8252）。ブラウザや入力の手段がない環境では、デバイスフロー（RFC 8628）を使います。

- **アプリの中の WebView は使わないでください。** アプリが入力中のパスワードや Cookie を読めてしまい、ブラウザに残っているログイン（シングルサインオン）・
  パスワードマネージャー・パスキーも使えません。必ずシステムのブラウザ（下の表の方式）で開きます。
- 公開クライアントには PKCE が必須です（`code_challenge` のない要求は断ります）。`state` と、`openid` を使うなら `nonce` も付けてください。
- ログアウトしても使い続けるアプリ（常駐するもの・CLI）は、スコープに `offline_access` を足します。足さなければ、リフレッシュトークンは
  ブラウザのログインに結び付き、利用者がブラウザでログアウトしたとき・ログインの期限が切れたときに失効します。
- リフレッシュトークンは使うたびに新しい値に替わります。古い値をもう一度使うと、系列ごと失効します（アプリは、常に最後に受け取った値を保存する）。
- トークンは、OS の安全な保管場所（iOS・macOS のキーチェーン、Android の Keystore、Windows の資格情報マネージャー、Linux の Secret Service）に置きます。

| 環境 | 開き方 | sruru に登録するリダイレクト URI | 方式（grant type） |
|---|---|---|---|
| iOS | `ASWebAuthenticationSession`（AppAuth-iOS など） | カスタムスキーム `com.example.app:/callback`、または Universal Links `https://app.example.com/callback` | 認可コード・リフレッシュトークン |
| Android | Custom Tabs（AppAuth-Android など） | カスタムスキーム `com.example.app:/callback`、または App Links `https://app.example.com/callback` | 認可コード・リフレッシュトークン |
| デスクトップ（Windows・macOS・Linux） | 既定のブラウザを開き、アプリは `127.0.0.1` の空いているポートで待ち受ける | `http://127.0.0.1/callback`（IPv6 なら `http://[::1]/callback`） | 認可コード・リフレッシュトークン |
| CLI（ブラウザを開ける） | デスクトップと同じ | `http://127.0.0.1/callback` | 認可コード・リフレッシュトークン |
| CLI（SSH の先・コンテナの中など、ブラウザを開けない）・テレビなどの端末 | 利用者が別の機器のブラウザで `https://id.example.com/device` を開く | 不要（空のまま登録できる） | デバイスコード・リフレッシュトークン |

リダイレクト URI の決まり:

- **カスタムスキーム**は、自分のドメインを逆にした名前にします（`com.example.app:/callback`。ほかのアプリと重ならないように。RFC 8252 7.1）。
  登録した文字列との完全一致で確かめます。ほかのアプリが同じスキームを名乗れる OS があるので、できれば Universal Links・App Links（`https://…`。こちらも完全一致）を使ってください。
- **ループバック**は `http://127.0.0.1/…` か `http://[::1]/…` で登録します。公開クライアントに限り、認可の要求の `redirect_uri` は**ポートだけ違ってよい**ので
  （RFC 8252 7.3）、アプリは OS から空いているポートをもらい、`http://127.0.0.1:51234/callback` のように指定します。スキーム・ホスト・パス・クエリは
  登録と同じにします。トークンの交換の `redirect_uri` には、認可の要求と同じ値（ポートまで）を送ります。
  `http://localhost/…` も登録できますが、ポートまで完全一致です（RFC 8252 8.3 が `localhost` を勧めていないため。名前の解決をほかに向けられることがある）。
- ログアウト後の URI（`post_logout_redirect_uri`）も、登録したループバックの URI とポートだけ違うものを受け付けます（公開クライアントだけ。パスは完全一致）。

### デスクトップ・CLI（ループバック）

```bash
# 1. アプリが 127.0.0.1 の空いているポート（例 51234）で待ち受け、code_verifier・state を作って、既定のブラウザで開く
https://id.example.com/oauth2/authorize?response_type=code&client_id=mycli&scope=openid%20profile%20offline_access
  &redirect_uri=http%3A%2F%2F127.0.0.1%3A51234%2Fcallback&state=<乱数>&code_challenge=<S256>&code_challenge_method=S256
# 2. ログインの後、ブラウザが http://127.0.0.1:51234/callback?code=…&state=…&iss=… に戻る（state と iss を確かめる）
# 3. コードをトークンに替える（シークレットは送らない）
curl -s https://id.example.com/oauth2/token -d grant_type=authorization_code -d client_id=mycli \
  -d code=<コード> -d redirect_uri=http://127.0.0.1:51234/callback -d code_verifier=<verifier>
```

### デバイスフロー（ブラウザを開けない CLI・端末）

アプリケーションの「使う方式」で「デバイスコード」を選んだクライアントだけが使えます。

```bash
# 1. 端末が開始する（公開クライアントは client_id だけ。機密クライアントはトークンのエンドポイントと同じ認証）
curl -s https://id.example.com/oauth2/device_authorization -d client_id=mycli --data-urlencode 'scope=openid profile offline_access'
# → {"device_code":"…","user_code":"BCDF-GHJK","verification_uri":"https://id.example.com/device",
#    "verification_uri_complete":"https://id.example.com/device?user_code=BCDF-GHJK","expires_in":600,"interval":5}
# 2. 端末は verification_uri と user_code を表示する（QR コードにするなら verification_uri_complete）
# 3. interval 秒ごとにトークンのエンドポイントに尋ねる
curl -s https://id.example.com/oauth2/token -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
  -d client_id=mycli -d device_code=<device_code>
```

- 利用者は、手元の機器のブラウザで `verification_uri` を開き、ログインして（多要素認証・IP 制限・利用できるグループの制限は通常のログインと同じ）、
  コードを入力し、アプリの名前と求めているスコープを確かめて「許可」か「拒否」を選びます。コード付きの URL で開いても、この確認は必ず出ます。
- 3 の応答: 許可を待っている間は `authorization_pending`、間隔より早く尋ねると `slow_down`（以後の間隔を 5 秒延ばすこと）、
  拒否されたら `access_denied`、期限（10 分）が切れたら `expired_token`。どれも HTTP 400 で、`error` に入ります。許可されたらトークンが返ります。
- `device_code` は 1 回だけ使えます（トークンを受け取った後にもう一度使うと、そのとき出したトークンも失効します）。
- `/oauth2/device_authorization` が HTTP 429（`temporarily_unavailable`）を返したら、確認待ちの要求が上限
  （クライアントごとに 500 件・全体で 5000 件）に達しています。`Retry-After` の秒数を待ってからやり直してください。
- 利用者には「自分で操作している端末のコードだけを入力する」よう案内してください（他人から送られたコードを入力させるフィッシングがあるため）。
- 複数のホスト名（ドメイン）で使うとき: `verification_uri` は、端末が開始の要求を送ったホスト名のものです。確認もトークンの取得も、同じホスト名で行います。

## メールのリンクで自動ログインさせる（マジックリンク）

サービスが自分で送るメールに「開くとログインできるリンク」を入れたいときに使う。

1. 管理画面のアプリケーションの設定で「マジックリンクの発行を許可する」を入れる（機密クライアントだけ）。
   これを入れると、そのサービスは利用者の受信箱と同じ強さの権限を持つ（リンクを使った人は sruru にもログインする）。
2. サービスのサーバーから発行する。`state`・PKCE の `code_verifier` はサービスのサーバー側に `state` をキーにして保存しておく
   （リンクを開くブラウザは、発行を求めたときのブラウザと違うことがあるので Cookie には頼れない）。

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" -H 'Content-Type: application/json' https://sruru.example.com/api/magic-links \
  -d '{"user": "taro@example.com", "redirectUri": "https://app.example.com/auth/callback",
       "scope": "openid email profile", "state": "…", "nonce": "…", "codeChallenge": "…", "codeChallengeMethod": "S256"}'
# → {"delivery": "url", "expiresIn": 900, "url": "https://sruru.example.com/magic?token=…"}
```

- `user` はユーザー名かメールアドレス。`redirectUri` は登録済みのリダイレクト URI と完全一致（1つだけなら省略可）。
- `"delivery": "email"` にすると、URL を返さずに sruru が利用者の確認済みのアドレスへ送る。
- リンクは 15 分（sruru の `MAGIC_LINK_MINUTES`）・1回限り。同じ利用者に新しく出すと前のものは使えなくなる。
  利用者ごとに 15 分で 5 回、クライアントごとに 15 分で 500 回まで（超えたら 429 `SRURU-2034`）。
- 発行できない相手: 無効・ロック中・アプリを使えるグループの外・sruru の管理者（403 `SRURU-2035`）。
3. 利用者がリンクを開くと確認の画面が出て、「ログインする」を押すと（多要素認証が必要ならその後）、`redirectUri` に
   `code`・`state`・`iss` が返る。あとは通常の認可コードと同じく `/oauth2/token` で交換する（ID トークンの `amr` は `magic`）。

## サービスを使える利用者を探す（まだログインしていない人への共有など）

サービスが、まだ一度もログインしていない人を、共有の相手などとして先に登録したいときに使う（例: skawau の共有の相手の候補）。

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" 'https://sruru.example.com/api/directory/users?q=taro&limit=10'
# → {"users": [{"sub": "taro", "name": "山田 太郎", "email": "taro@example.com"}]}
```

- 機密クライアントだけ使える（公開クライアントは 403 `SRURU-2045`、クライアントの認証の失敗は 401 `SRURU-2044`）。
- アプリの設定の「利用者を探せる」を外すと、403 `SRURU-2075`（サービスの側は、知っている人だけを候補にする）。今の設定は `GET /api/directory/settings` で読める。
- `q` はユーザー名・名前・メールアドレスの部分一致。`limit` は既定 10・最大 50。無効の人とサービスアカウントは返さない。
- 「アクセスを制限する」アプリなら、アクセスを許したグループ（子グループ・動的グループを含む）の人だけを返す。
- `sub` はそのクライアントの ID トークンの `sub` と同じ値（アプリの `sub` の形式に従う）なので、ログインしたときに同じ人として結び付けられる。
  `email` は確認済みのアドレスだけ（未確認なら `null`）。

## グループを探す（まだだれもそのグループでログインしていないサービスでの共有など）

サービスが、ID トークンの `groups` クレームでしかグループを知らないとき、まだメンバーのだれもログインしていないグループは
サービスの側にない。共有の相手などとして先に登録したいときに使う（例: skiwi の共有設定の候補）。

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" 'https://sruru.example.com/api/directory/groups?q=営業&limit=10'
# → {"groups": [{"name": "営業部"}]}
```

- 認証は `GET /api/directory/users` と同じ（機密クライアントの Basic）。
- 返すのは sruru のすべてのグループの名前。知らせたくないアプリは、アプリの設定の「グループの名前を探せる」を外す（403 `SRURU-2076`）。
- `q` は名前の部分一致（大文字小文字は区別しない. 空ならすべて）。`limit` は既定 10・最大 50。名前の順に返す。
- `name` は `groups` クレームに入る名前と同じなので、ログインしたときに同じグループとして結び付けられる。

## 利用者がいまも使えるかを照らし合わせる（1 日 1 回など）

下の「利用者の情報の変更・使えなくなったことを受け取る」の知らせを取りこぼしたときの保険として、
サービスが知っている利用者が、いまもそのアプリを使えるかを問い合わせる。

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" -H 'Content-Type: application/json' https://sruru.example.com/api/directory/status \
  -d '{"subs": ["taro", "hanako", "jiro"]}'
# → {"users": [{"sub": "taro", "status": "active"},
#              {"sub": "hanako", "status": "revoked", "reason": "access_removed"},
#              {"sub": "jiro", "status": "unknown"}]}
```

- 認証は `GET /api/directory/users` と同じ（機密クライアントの Basic. 公開クライアントは 403 `SRURU-2045`、失敗は 401 `SRURU-2044`）。
- `subs` は 1 回 500 件まで（超えたら 400 `SRURU-2048`）。多いときは 500 件ずつに分けて呼ぶ。応答は `subs` の順（重なりは 1 つにまとめる）。
- `sub` はそのクライアントの ID トークンの `sub` と同じ値（アプリの `sub` の形式に従って解く）。
- `status`:
  - `active`: 有効で、そのアプリを使えて（アクセスを制限したアプリなら許したグループにいて）、同意を求めるアプリなら同意がある。
  - `revoked`: いるが使えない。`reason` は知らせの `user-revoked` と同じ（`disabled`・`access_removed`・`consent_revoked`）。
  - `unknown`: その `sub` の人が見つからない（削除した・`sub` の形式を変えたなど）。**何もしない**。
    削除は知らせ（`deleted`）で止めるので、ここで止めなくてよい。`sub` の形式を変えたときに全員を止めないため。
- 受け手は `revoked` を止め、`active` を（sruru で止めていたなら）戻す。つながらない・5xx・時間切れのときは何もしない。

## 利用者がアプリを解約したことを知らせる

アプリで利用者が解約（退会）したら、sruru に知らせる。そのアプリとのつながりを外し、ほかに sruru を使う理由がなければユーザーも消す。

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" -H 'Content-Type: application/json' https://sruru.example.com/api/apps/leave \
  -d '{"sub": "<その利用者の ID トークンの sub>"}'
# → {"result": "deleted", "reasons": []}
# → {"result": "unlinked", "reasons": ["other_apps"]}
# → {"result": "not_found", "reasons": []}
```

- 機密クライアントだけ使える（公開クライアントは 403 `SRURU-2046`、クライアントの認証の失敗は 401 `SRURU-2044`）。どのホスト名に送ってもよい。
- `sub` はそのクライアントの ID トークンの `sub` と同じ値（アプリの `sub` の形式に従う）。
- 必ず行うこと: そのアプリのトークン・連携の失効、同意と利用の記録の削除。
- ユーザーを消すのは、残す理由がないときだけ。残したときは `result` が `unlinked` で、`reasons` に理由が入る:
  - `other_apps`: ほかのアプリとつながりがある（そのアプリにログインした記録・同意・有効なトークン）
  - `groups`: 解約したアプリのアクセス用でないグループに、手動で入っている（社員など）
  - `admin`（管理者）・`service`（サービス用）・`managed`（SCIM など外部のディレクトリで管理）
- ユーザーを消すときは、ほかのログインも終わらせ、バックチャネルのログアウトを送る。監査ログは `app.leave`（と `user.delete`）。
- 同じ要求を繰り返してもよい（消した後は `not_found`）。アプリ側の解約の処理と、この呼び出しの成否は分けて扱い、失敗したら後でやり直す。

## 利用者の情報の変更・使えなくなったことを受け取る

利用者が sruru で名前・メールアドレス・属性・アイコンを変えたら、ログインし直さなくてもアプリに届くようにできる。
また、利用者がそのアプリを使えなくなったら（無効化・アクセスを許すグループから外れた・同意の取り消し・削除）、それも届く。
管理画面のアプリケーションの設定で「利用者の情報の変更を知らせる URI」を入れると、変わるたびに sruru がそこへ送る。
知らせは 2 種類で、sruru が送る時点の状態で決める。

```
POST <登録した URI>
Content-Type: application/x-www-form-urlencoded

user_update_token=<JWT>
```

JWT の中身（ヘッダーの `typ` は `secevent+jwt`。ID トークンと同じ鍵で署名する。JWKS で確かめる）:

```json
{
  "iss": "https://sruru.example.com",
  "aud": "<client_id>",
  "iat": 1767225600, "exp": 1767225900, "jti": "…",
  "sub": "<その利用者の ID トークンの sub>",
  "events": {"urn:sbirds:event:user-updated": {}},
  "claims": {"name": "山田 太郎", "email": "taro@example.com", "email_verified": true}
}
```

### 使える人の値の更新（`urn:sbirds:event:user-updated`）

有効で、そのアプリを使えて、同意がある人に送る（上の例）。

- 受け取ったら、署名・`iss`・`aud`・`exp` と、`events` に `urn:sbirds:event:user-updated` があることを確かめ、`sub` の利用者を `claims` の値で更新して 2xx を返す。
  `jti` を控えて、同じ JWT を 2 回受け付けないようにする。
- sruru で使えなくなっていた人が戻った（有効に戻した・グループに戻した・同意し直した）ときにも送る。
  受け手は、これを「sruru で止めていたなら戻す」の合図にもする（管理者がアプリで手で止めた分は残す）。
- `claims` は ID トークンと同じ作り方（そのクライアントのスコープと、追加のクレームの対応）。メールアドレスは確認済みのものだけ。
- 送るのは、そのアプリにログインしたことのある利用者の分だけ。続けて変わったときは、最後の値で 1 回にまとまることがある。
- 2xx 以外・つながらないときは、30 秒から間隔を倍にしながら（最大 1 時間）10 回まで送り直す。順序は保証しないので、`iat` の古い知らせで新しい値を上書きしないようにする。
- 続けて 5 回送れなかったアプリへは、一時的に送らない（1 分から倍にしながら最大 1 時間。期限が来たら 1 件だけ試す）。止めている間の知らせは捨てずに残り、送れるようになったら送る。管理者はアプリの設定の画面から、すぐ再開できる。
- 複数のホスト名で使っているときは、`iss` はその利用者がそのアプリを使ったホスト名の issuer になる。

### 使えなくなった（`urn:sbirds:event:user-revoked`）

それ以外の人に送る。`claims` は入れない（もう値を渡してよい人ではないため）。共通の項目（`iss`・`aud`・`iat`・`exp`・`jti`・`sub`・ヘッダーの `typ`）は同じ。

```json
{
  "iss": "https://sruru.example.com",
  "aud": "<client_id>",
  "iat": 1767225600, "exp": 1767225900, "jti": "…",
  "sub": "<その利用者の ID トークンの sub>",
  "events": {"urn:sbirds:event:user-revoked": {"reason": "disabled"}}
}
```

- `reason`（上から順に見て、最初に当たったもの）:
  - `disabled`: sruru で無効にした。
  - `access_removed`: アクセスを制限したアプリで、許したグループから外れた（グループの出入り・動的グループの計算し直し・アプリの設定の変更）。
  - `consent_revoked`: 同意を求めるアプリで、同意を取り消した。
  - `deleted`: sruru から消した。`sub` は、消す前にそのアプリ向けに控えた値。
- 受け取ったら、その利用者を止め（画面のログインを終わらせ、トークンを使えなくする）、2xx を返す。止めた理由が sruru であることを、
  管理者が手で止めた分と分けて控えておくと、`user-updated` で戻せる。
- 送り先が登録されていない・無効なアプリには送らない。バックチャネルのログアウトは、これとは別に今までどおり送る。

### 受け手の約束

- **何度呼ばれても同じ結果にする**。送り直し・同じ知らせの繰り返し・`user-revoked` と `user-updated` の行き来があるので、
  「止める」「戻す」「値を入れる」は、何回呼ばれても同じ状態になるように作る（止めてあるなら止めたまま 2xx を返すなど）。
- 処理に失敗したら 5xx を返す（sruru が送り直す）。署名などの確かめに失敗したら 4xx。
- 順序は保証しない。知らせのあとの状態が気になるときは、上の照らし合わせ（`POST /api/directory/status`）で確かめる。

## 他のシステムからユーザーを移す（bcrypt のハッシュ）

`POST /api/admin/users`（admin スコープの API トークン）に、平文のパスワードの代わりに `passwordHash` を渡す。
トークンでは管理者は作れない（`isAdmin`・管理者のグループは画面から付ける）。重すぎるハッシュ（bcrypt のコスト 15 以上など）は受け付けない。
jBCrypt などの bcrypt（`$2a$`・`$2b$`・`$2y$`）と Argon2id（PHC 形式）を受け付け、利用者が初めてログインしたときに Argon2id に置き換わる。
移す元が、パスワードの SHA-256 の 16 進（小文字 64 文字。入力は UTF-8）を bcrypt にしていた（`BCrypt.hashpw(sha256hex(pw), …)`）ときは、
元の値の前に `sha256hex-bcrypt$` を付けて渡す（例 `sha256hex-bcrypt$$2a$10$…`）。
作成のときだけ使える（更新では受け付けない）。移す元で確認してあるアドレスなら `"emailVerified": true` も付ける。

```bash
curl -H "Authorization: Bearer $SRURU_TOKEN" -H 'Content-Type: application/json' https://sruru.example.com/api/admin/users \
  -d '{"username": "taro", "name": "山田 太郎", "email": "taro@example.com", "emailVerified": true,
       "passwordHash": "$2a$10$…"}'
```

## カスタム属性をクレームにする

管理画面の「属性」で属性を定義し（例 `department`）、アプリの「クレーム・属性の対応」に行を足します。

| 名前 | 式 | スコープ |
|---|---|---|
| `department` | `{{user.attributes.department}}` | `profile` |
| `roles` | `{{user.groups \| filter_prefix:"myapp-" \| strip_prefix:"myapp-"}}` | （空 = 常に） |
| `display` | `{{user.family_name}} {{user.given_name}}` | |

使える値: `user.id`・`username`・`email`・`email_verified`・`name`・`given_name`・`family_name`・`picture`・`locale`・`zoneinfo`・
`phone_number`・`is_admin`・`source`・`external_id`・`groups`・`group_ids`・`attributes.<キー>`、`app.slug`・`app.name`。
フィルター: `lower`・`upper`・`trim`・`default:"値"`・`join:","`・`split:","`・`first`・`last`・`filter_prefix:"p"`・`strip_prefix:"p"`・
`replace:"a":"b"`・`prepend:"p"`・`append:"s"`・`unique`・`email_local`・`email_domain`・`string`・`bool`。
`user.email` は確認済みのメールアドレスです（確認待ちの間は以前の確認済みのアドレス。なければ空で、`email_verified` は `false`）。
アプリの画面の「試す」で、ユーザーを選んで実際に渡す値を確かめられます。

## SAML の SP

1. SP のメタデータ（XML）があれば、アプリの作成の画面に貼り付けて読み込みます（エンティティ ID・ACS・証明書が入る）。
2. NameID の式（既定 `{{user.email}}`）と形式を選びます。永続的な ID にするなら `{{user.id}}` と `persistent`。
   `user.email` は確認済みのアドレスだけなので、確認済みのアドレスがないユーザーは NameID が空になります（メールアドレスを確認してもらうか、`{{user.id}}` を使う）。
3. SP には sruru のメタデータ `https://id.example.com/saml/metadata` を登録します（SSO の URL `…/saml/sso`、証明書を含む）。
4. 対応がなければ `email`・`name`・`username`・`givenName`・`surname`・`groups` の属性を送ります。

## 複数のホスト名（ドメイン）で使う

管理画面の「ドメイン」でホスト名を登録すると、同じ sruru をそのホスト名でも公開でき、ホスト名ごとにポリシーと表示を変えられます
（DNS とリバースプロキシは別に設定します。リバースプロキシは `Host` か `X-Forwarded-Host` をそのまま渡します）。

- 各ホスト名は自分の issuer・エンティティ ID を持ちます（`https://<ホスト名>/.well-known/openid-configuration`・`https://<ホスト名>/saml/metadata`）。
  サービスには、使いたいポリシーのホスト名の URL を設定します。クライアント ID・シークレット・署名鍵は全ホスト名で共通です。
- ログイン（Cookie）とトークンはホスト名ごとです。あるホスト名で出した認可コード・トークンは、ほかのホスト名では使えません。
- 外部 IdP をそのホスト名からも使うなら、`https://<ホスト名>/auth/fed/<スラッグ>/callback` も外部 IdP に登録します。
- ドメインの編集の「ポータル・個人設定」で、ポータルを開いたときに使えるアプリが1つだけならそのアプリへ移す、個人設定の
  「API トークン」（そのホスト名からは作れなくなる）・「所属しているグループ」・プロフィールの項目を出さない、を選べます。
  そのホスト名で無効・ポータルに出さないと上書きしたアプリは、個人設定の「許可したアプリケーション」にも出ません。
- アプリケーションの名前・説明・ロゴ・有効・ポータルに出すかは、アプリケーションの画面の「ドメインごとの基本設定」で
  ホスト名ごとに置き換えられます（ポータル・ログインと同意の画面・ID トークンの `sbirds_apps` など）。「無効」にしたホスト名からは
  認可できません（`access_denied`）。グループごとの表示名・ロゴがあれば、そちらが使われます。
- `sub` とリダイレクト URI はホスト名に依りません。アプリの issuer を別のホスト名に切り替えても、同じ利用者の `sub` は変わりません。
- ログアウトの `id_token_hint` は、sruru のどのホスト名が出した ID トークンでも受け付けます（切り替え前にログインした人も、
  `post_logout_redirect_uri` でアプリに戻れます）。切り替えた後は、利用者は新しいホスト名で 1 回ログインし直します。

## SCIM で外部から同期する

1. 管理者で API トークンを作ります（スコープ `scim`）。サービスアカウント（管理画面でユーザーを「サービスアカウント」として作り、管理者にする）に発行するのがおすすめです。
2. 送り手（Entra ID のエンタープライズアプリのプロビジョニングなど）に、テナントの URL `https://id.example.com/scim/v2` とトークンを設定します。
3. Enterprise User 拡張の属性（`department` など）は、属性の定義の「SCIM のパス」に
   `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department` のように書くと、カスタム属性に入ります。

## Google Workspace / Microsoft Entra ID

管理画面の「外部 IdP」で追加します。表示されるコールバック URL（`https://id.example.com/auth/fed/<スラッグ>/callback`）を、
Google Cloud の OAuth クライアント・Entra のアプリの登録のリダイレクト URI に登録します。

- **ログイン**: 許可するドメイン（Google は Workspace のドメイン（hd）、Entra はテナント ID。Entra のメールアドレスは、ここに書いたテナントのときだけ信頼します）、初めてのログインでのユーザーの作成、
  同じメールアドレスのユーザーへの結び付け、外部での多要素認証を認めるか、を選べます。
- **ディレクトリの同期**:
  - Google: ドメイン全体の委任を許可したサービスアカウントの JSON 鍵と、管理者のメールアドレス。
    スコープ `admin.directory.user.readonly`・`admin.directory.group.readonly`・`admin.directory.group.member.readonly`。
  - Entra: アプリの登録のテナント ID・クライアント ID・シークレット。Graph のアプリケーションの権限 `User.Read.All`・`GroupMember.Read.All`。
  - 同期したユーザーは外部の IdP でのログインと自動で結び付きます（Google の sub、Entra の oid がディレクトリの ID と同じ）。
    ディレクトリから消えたユーザーは無効に、消えたグループは削除します。
