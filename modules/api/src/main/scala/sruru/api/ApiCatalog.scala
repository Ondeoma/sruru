package sruru.api

/** REST API の一覧（GET /api/endpoints・MCP の list_api_endpoints）. 型は modules/shared の Dto.scala. */
object ApiCatalog {
  final case class Endpoint(method: String, path: String, description: String)

  val all: List[Endpoint] = List(
    // ---------------------------------------------------------------- 画面の設定・ログイン（ログインしていなくても使える）
    Endpoint("GET", "/api/client-config", "画面の設定 → ClientConfigDto"),
    Endpoint("POST", "/api/setup", "最初の管理者を作る（起動時のログに出るトークンが必要） SetupReq → 204"),
    Endpoint("POST", "/api/login/start", "ログインを始める LoginStartReq → FlowDto"),
    Endpoint("GET", "/api/login/flow/{flowId}", "ログインの途中の状態 → FlowDto"),
    Endpoint("POST", "/api/login/password", "ユーザー名とパスワード PasswordLoginReq → FlowDto"),
    Endpoint("POST", "/api/login/mfa", "2つ目の要素 MfaReq{method: totp|email|recovery, remember: このブラウザでは省略する} → FlowDto"),
    Endpoint(
      "POST",
      "/api/login/passkey/options",
      "パスキーの要求（identify: パスワードなし. mfa: 2つ目の要素） FlowReq → PasskeyOptionsDto"
    ),
    Endpoint("POST", "/api/login/passkey", "パスキーで確かめる PasskeyLoginReq → FlowDto"),
    Endpoint("POST", "/api/login/mfa/email", "メールでコードを送る FlowReq → FlowDto"),
    Endpoint("POST", "/api/login/enroll/totp", "認証アプリの登録を始める（必須のとき） FlowReq → FlowDto(totpSetup)"),
    Endpoint("POST", "/api/login/enroll/totp/verify", "認証アプリの登録を終える FlowTotpVerifyReq → FlowDto(recoveryCodes)"),
    Endpoint("POST", "/api/login/continue", "回復コードを確認した後に続ける FlowReq → FlowDto"),
    Endpoint("POST", "/api/login/change-password", "パスワードの変更（必須のとき） FlowPasswordReq → FlowDto"),
    Endpoint("POST", "/api/login/attributes", "必須の属性の入力（空のとき） FlowAttributesReq → FlowDto"),
    Endpoint("POST", "/api/login/register", "アカウントを作る（設定で許可されているとき） RegisterReq → FlowDto"),
    Endpoint("POST", "/api/login/forgot", "パスワードの再設定のメールを送る ForgotReq → 204"),
    Endpoint("POST", "/api/login/reset", "パスワードを再設定する ResetReq → 204"),
    Endpoint("POST", "/api/login/magic", "マジックリンクを使う（確認の画面のボタンから） MagicLoginReq → FlowDto"),
    Endpoint(
      "POST",
      "/api/magic-links",
      "サービスがマジックリンクを発行する（Authorization: Basic client_id:client_secret. 許可したクライアントだけ） MagicLinkReq → MagicLinkDto"
    ),
    Endpoint(
      "GET",
      "/api/directory/users?q=&limit=",
      "サービスが、使える利用者を探す（Authorization: Basic client_id:client_secret. 機密クライアントのみ. アプリの設定で止められる） → {users: [{sub, name, email}]}"
    ),
    Endpoint(
      "GET",
      "/api/directory/groups?q=&limit=",
      "サービスが、グループを名前の一部で探す（Basic. 機密クライアントのみ. 名前は groups クレームと同じ. アプリの設定で止められる） → {groups: [{name}]}"
    ),
    Endpoint(
      "POST",
      "/api/directory/status",
      "サービスが、利用者がいまも使えるかを照らし合わせる（Basic. 機密クライアントのみ） {subs: [..500件まで]} → {users: [{sub, status: active|revoked|unknown, reason?}]}"
    ),
    Endpoint(
      "GET",
      "/api/directory/settings",
      "サービスが、連携の設定を読む（Basic. 機密クライアントのみ） → {avatarSync, directoryUsers, directoryGroups}"
    ),
    Endpoint(
      "PUT",
      "/api/directory/avatar?sub=",
      "サービスが、利用者の上げたアイコンを sruru のアイコンにする（Basic. アイコンの連携を有効にしたアプリだけ. 本文は PNG・JPEG・WebP・GIF） → 204"
    ),
    Endpoint("DELETE", "/api/directory/avatar?sub=", "サービスが、利用者の sruru のアイコンを外す（Basic. アイコンの連携を有効にしたアプリだけ） → 204"),
    Endpoint("GET", "/auth/cert?flow={flowId}", "クライアント証明書でログイン（ブラウザで開く）"),
    Endpoint("GET", "/auth/fed/{slug}/start?flow={flowId}", "外部の IdP でログイン（ブラウザで開く）"),
    Endpoint("GET", "/api/auth-requests/{requestId}", "認可の要求（アプリ名・スコープ） → AuthRequestDto"),
    Endpoint("GET", "/api/logout-app?client_id=", "ログアウトの確認に出すアプリ（名前・アイコン） → AppBriefDto"),
    Endpoint("POST", "/api/auth-requests/{requestId}/select", "アカウントを選んで続ける SwitchReq → RedirectDto"),
    Endpoint("POST", "/api/consent", "同意する・しない ConsentReq → RedirectDto"),
    Endpoint("POST", "/api/device/verify", "デバイスフロー: 端末に表示されたコードを入力する（ログインが必要） DeviceVerifyReq → RedirectDto"),
    Endpoint("POST", "/api/device/decide", "デバイスフロー: 端末を許可する・しない ConsentReq → RedirectDto"),
    Endpoint("GET", "/api/accounts", "このブラウザでログインしているアカウント → [AccountDto]"),
    Endpoint("POST", "/api/accounts/switch", "使用中のアカウントを切り替える SwitchReq → 204"),
    Endpoint("POST", "/api/accounts/logout", "ログアウト（userId なしならすべて） AccountLogoutReq → 204"),
    // ---------------------------------------------------------------- 自分
    Endpoint("GET", "/api/me", "自分の情報 → MeDto"),
    Endpoint("PUT", "/api/me", "プロフィールを変える MeUpdateReq → MeDto"),
    Endpoint("POST", "/api/me/avatar", "アイコンの画像を登録（本文は画像そのもの. Content-Type: image/png|jpeg|webp|gif. 512KB まで）"),
    Endpoint("DELETE", "/api/me/avatar", "アイコンの画像を外す"),
    Endpoint("POST", "/api/me/password", "パスワードを変える PasswordChangeReq → 204"),
    Endpoint(
      "POST",
      "/api/apps/leave",
      "利用者がアプリを解約したことを知らせる AppLeaveReq（sub）→ AppLeaveDto（アプリのクライアント認証 Basic. 機密クライアントのみ）"
    ),
    Endpoint(
      "POST",
      "/api/me/delete",
      "自分のアカウントを削除する DeleteMeReq（自分のユーザー名）→ 204（ポリシーで許可されているとき. 画面のみ・直前のログインが必要）"
    ),
    Endpoint("POST", "/api/me/totp", "認証アプリの登録を始める → TotpSetupDto"),
    Endpoint("POST", "/api/me/totp/verify", "認証アプリの登録を終える TotpVerifyReq → RecoveryCodesDto（初めての登録のときだけコードあり）"),
    Endpoint("DELETE", "/api/me/totp/{id}", "認証アプリを外す"),
    Endpoint("POST", "/api/me/recovery-codes", "回復コードを作り直す → RecoveryCodesDto"),
    Endpoint("GET", "/api/me/trusted-browsers", "2段階認証を省略しているブラウザ → [TrustedBrowserDto]"),
    Endpoint("DELETE", "/api/me/trusted-browsers", "2段階認証を省略しているブラウザをすべて取り消す"),
    Endpoint("DELETE", "/api/me/trusted-browsers/{id}", "2段階認証を省略しているブラウザを取り消す"),
    Endpoint("GET", "/api/me/passkeys", "登録したパスキー（ほかのホスト名のものも） → [PasskeyDto]"),
    Endpoint("POST", "/api/me/passkeys/options", "このホスト名にパスキーを登録する要求 → PasskeyOptionsDto（直前のログインが要る）"),
    Endpoint("POST", "/api/me/passkeys", "パスキーを登録する PasskeyRegisterReq → PasskeyDto（直前のログインが要る）"),
    Endpoint("DELETE", "/api/me/passkeys/{id}", "パスキーを外す（直前のログインが要る）"),
    Endpoint("PUT", "/api/me/mfa/email", "メールのコードでの2段階認証を有効・無効にする MfaEmailReq（直前のログインが要る）"),
    Endpoint("GET", "/api/me/apps", "使えるアプリケーション（ポータル） → [AppBriefDto]"),
    Endpoint("GET", "/api/me/sessions", "ログインしている端末 → [LoginSessionDto]"),
    Endpoint("DELETE", "/api/me/sessions", "いま使っている端末以外のログインをすべて終わらせる"),
    Endpoint("DELETE", "/api/me/sessions/{id}", "端末のログインを終わらせる"),
    Endpoint("GET", "/api/me/tokens", "API トークン → [ApiTokenDto]"),
    Endpoint("POST", "/api/me/tokens", "API トークンを作る TokenReq → CreatedTokenDto"),
    Endpoint("DELETE", "/api/me/tokens/{id}", "API トークンを削除"),
    Endpoint("GET", "/api/me/consents", "許可したアプリケーション → [ConsentDto]"),
    Endpoint("DELETE", "/api/me/consents/{appId}", "許可を取り消す（トークンも失効）"),
    Endpoint("GET", "/api/me/oauth", "OAuth で連携しているサービス → [OAuthGrantDto]"),
    Endpoint("DELETE", "/api/me/oauth/{clientId}", "OAuth の連携をやめる（トークンも失効）"),
    Endpoint("GET", "/api/me/certs", "登録した証明書 → [UserCertDto]"),
    Endpoint("POST", "/api/me/certs", "証明書を登録 CertReq{pem} → UserCertDto"),
    Endpoint("DELETE", "/api/me/certs/{id}", "証明書を外す"),
    Endpoint("POST", "/api/me/email/verify", "メールアドレスの確認のメールを送る → 204"),
    Endpoint("POST", "/api/me/email/confirm", "メールアドレスを確認する {token} → 204"),
    // ---------------------------------------------------------------- 管理
    Endpoint("GET", "/api/admin/dashboard", "概要 → DashboardDto"),
    Endpoint("GET", "/api/admin/idp-info", "この IdP の接続情報 → IdpInfoDto"),
    Endpoint(
      "GET",
      "/api/admin/users?q=&status=active|disabled|locked|service|admin&groupId=&source=&limit=&offset=",
      "ユーザーの一覧 → UserListDto"
    ),
    Endpoint(
      "POST",
      "/api/admin/users",
      "ユーザーを作る UserReq → UserDto（移行: passwordHash に bcrypt（$2a$ など）・sha256hex-bcrypt$ + bcrypt・Argon2id のハッシュを渡せる. ログインに成功したら Argon2id に置き換わる）"
    ),
    Endpoint("GET", "/api/admin/users/{id}", "ユーザーの詳細 → UserDetailDto"),
    Endpoint("PUT", "/api/admin/users/{id}", "ユーザーを変える UserReq（password は無視. passwordHash は受け付けない） → UserDto"),
    Endpoint("DELETE", "/api/admin/users/{id}", "ユーザーを削除"),
    Endpoint(
      "POST",
      "/api/admin/users/{id}/password",
      "パスワードを設定・リセット SetPasswordReq（password なしなら生成. sendInvite でログインの案内〈URL・ユーザー名・パスワード〉をメールで送る. domain は URL のホスト名） → GeneratedPasswordDto"
    ),
    Endpoint(
      "POST",
      "/api/admin/users/import",
      "CSV で一括登録 UserImportReq（1 行目は見出し: username・name・email・groups〈; 区切り〉・password など. dryRun なら確かめるだけ. sendInvite で案内のメール） → UserImportDto"
    ),
    Endpoint("POST", "/api/admin/users/{id}/unlock", "ロックを解除"),
    Endpoint("POST", "/api/admin/users/{id}/magic-link", "ログインのリンクを登録されているアドレスへメールで送る → MagicLinkDto"),
    Endpoint("POST", "/api/admin/users/{id}/reset-mfa", "多要素認証の登録を消す"),
    Endpoint("POST", "/api/admin/users/{id}/logout", "すべての端末からログアウトさせ、トークンを失効"),
    Endpoint("DELETE", "/api/admin/users/{id}/sessions/{sessionId}", "1つのログインを終わらせる"),
    Endpoint("DELETE", "/api/admin/users/{id}/consents/{appId}", "ユーザーの許可を取り消す（トークンも失効）"),
    Endpoint("POST", "/api/admin/users/{id}/avatar", "アイコンの画像を登録（本文は画像）"),
    Endpoint("DELETE", "/api/admin/users/{id}/avatar", "アイコンの画像を外す"),
    Endpoint("POST", "/api/admin/users/{id}/certs", "証明書を登録 CertReq → UserCertDto"),
    Endpoint("DELETE", "/api/admin/users/{id}/certs/{certId}", "証明書を外す"),
    Endpoint("POST", "/api/admin/users/{id}/tokens", "サービスアカウントなどの API トークンを作る TokenReq → CreatedTokenDto"),
    Endpoint("GET", "/api/admin/groups", "グループの一覧 → [GroupDto]"),
    Endpoint(
      "POST",
      "/api/admin/groups",
      "グループを作る GroupReq（rule は {match: all|any, conditions: [{path, op, value, values}]}） → GroupDto"
    ),
    Endpoint("GET", "/api/admin/groups/{id}", "グループ → GroupDto"),
    Endpoint("PUT", "/api/admin/groups/{id}", "グループを変える GroupReq → GroupDto"),
    Endpoint("DELETE", "/api/admin/groups/{id}", "グループを削除"),
    Endpoint("GET", "/api/admin/groups/{id}/members", "メンバー → GroupMembersDto"),
    Endpoint("PUT", "/api/admin/groups/{id}/members", "手動のメンバーを置き換える MembersReq"),
    Endpoint("POST", "/api/admin/groups/{id}/members", "メンバーを加える MembersReq"),
    Endpoint("DELETE", "/api/admin/groups/{id}/members/{userId}", "メンバーを外す"),
    Endpoint("GET", "/api/admin/attributes", "カスタム属性の定義 → [AttributeDefDto]"),
    Endpoint("PUT", "/api/admin/attributes/{key}", "カスタム属性を定義 AttributeDefDto"),
    Endpoint("DELETE", "/api/admin/attributes/{key}", "カスタム属性の定義を削除"),
    Endpoint("GET", "/api/admin/apps", "アプリケーションの一覧 → [AppDto]"),
    Endpoint("POST", "/api/admin/apps", "アプリケーションを作る AppReq → AppCreatedDto（clientSecret はこの1回だけ）"),
    Endpoint("GET", "/api/admin/apps/{id}", "アプリケーション → AppDto"),
    Endpoint("PUT", "/api/admin/apps/{id}", "アプリケーションを変える AppReq → AppDto"),
    Endpoint("DELETE", "/api/admin/apps/{id}", "アプリケーションを削除"),
    Endpoint("POST", "/api/admin/apps/{id}/secret", "クライアントシークレットを作り直す → SecretDto"),
    Endpoint("GET", "/api/admin/apps/{id}/domain-overrides", "ドメインごとの基本設定の上書き → [AppDomainOverrideDto]"),
    Endpoint(
      "PUT",
      "/api/admin/apps/{id}/domain-overrides",
      "ドメインごとの上書きを置き換える AppDomainOverridesReq → [AppDomainOverrideDto]"
    ),
    Endpoint("POST", "/api/admin/apps/{id}/icon", "アイコンを登録（本文は画像）"),
    Endpoint("DELETE", "/api/admin/apps/{id}/icon", "アイコンを外す"),
    Endpoint("POST", "/api/admin/apps/{id}/preview", "このユーザーに渡すクレーム・SAML 属性の見本 PreviewReq → JSON"),
    Endpoint("POST", "/api/admin/saml/parse-metadata", "SP のメタデータ（XML の本文）から SamlDto を作る → SamlDto"),
    Endpoint("POST", "/api/admin/expr/test", "式を試す {expression, userId} → {value} または {error}"),
    Endpoint("GET", "/api/admin/policies", "ポリシー → PoliciesDto"),
    Endpoint("GET", "/api/admin/domains", "ドメイン（アクセスするホスト名ごとのポリシーの上書き）の一覧 → DomainsDto"),
    Endpoint("POST", "/api/admin/domains", "ドメインを追加 DomainReq → DomainDto"),
    Endpoint("PUT", "/api/admin/domains/{id}", "ドメインの説明・上書きを変える DomainReq（ホスト名は変えられない） → DomainDto"),
    Endpoint("DELETE", "/api/admin/domains/{id}", "ドメインを削除（そのホスト名でのログインも終わる）"),
    Endpoint("PUT", "/api/admin/policies", "ポリシーを変える PoliciesDto"),
    Endpoint("GET", "/api/admin/federation", "外部の IdP → [FederationDto]"),
    Endpoint(
      "POST",
      "/api/admin/federation",
      "外部の IdP を追加 FederationReq（kind: google|entra|oidc. syncConfig: google {serviceAccountJson, adminEmail, customer} / entra {tenantId, clientId, clientSecret}） → FederationDto"
    ),
    Endpoint(
      "PUT",
      "/api/admin/federation/{id}",
      "外部の IdP を変える FederationReq（clientSecret・syncConfig は変えるときだけ） → FederationDto"
    ),
    Endpoint("DELETE", "/api/admin/federation/{id}", "外部の IdP を削除"),
    Endpoint("POST", "/api/admin/federation/{id}/sync", "ディレクトリを今すぐ同期 → SyncResultDto"),
    Endpoint("GET", "/api/admin/cert-authorities", "クライアント証明書の認証局 → [CertAuthorityDto]"),
    Endpoint("POST", "/api/admin/cert-authorities", "認証局を追加 CertAuthorityReq → CertAuthorityDto"),
    Endpoint("DELETE", "/api/admin/cert-authorities/{id}", "認証局を削除"),
    Endpoint("GET", "/api/admin/tokens", "すべての API トークン → [ApiTokenDto]"),
    Endpoint("DELETE", "/api/admin/tokens/{id}", "API トークンを削除"),
    Endpoint("GET", "/api/admin/keys", "署名鍵 → [KeyDto]"),
    Endpoint("POST", "/api/admin/keys/rotate?alg=RS256|ES256|ML-DSA-65", "署名鍵を入れ替える → KeyDto"),
    Endpoint("DELETE", "/api/admin/keys/{kid}", "使っていない鍵を退役させる"),
    Endpoint(
      "GET",
      "/api/admin/audit?q=&action=&actorId=&targetId=&from=&to=&success=&via=&limit=&offset=",
      "監査ログ → AuditListDto"
    ),
    Endpoint("GET", "/api/admin/audit.csv?…", "監査ログの CSV（同じ条件）"),
    Endpoint("POST", "/api/admin/audit/verify", "監査ログの改ざんの検査 → AuditVerifyDto"),
    Endpoint("GET", "/api/endpoints", "この一覧")
  )
}
