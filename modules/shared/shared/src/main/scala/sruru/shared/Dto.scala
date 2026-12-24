package sruru.shared

import io.circe.*
import io.circe.derivation.ConfiguredCodec

import java.util.UUID

// バックエンド(JVM)と画面(Scala.js)の両方で使う API の型。日時は Timestamp（JVM では Instant）。
// 足りないキーは既定値になる（Policies.scala の given Configuration）。

/** API トークンのスコープ. */
object TokenScopes {
  val Read = "read"
  val Write = "write"
  val Admin = "admin"
  val Scim = "scim"
  val all: List[String] = List(Read, Write, Admin, Scim)
  def label(s: String): String = s match {
    case Read => "参照（read）"
    case Write => "変更（write）"
    case Admin => "管理（admin・管理者のみ）"
    case Scim => "SCIM（プロビジョニング・管理者のみ）"
    case other => other
  }
}

/** 属性の種類. */
object AttrKinds {
  val all: List[(String, String)] =
    List("string" -> "文字列", "number" -> "数値", "boolean" -> "真偽値", "date" -> "日付", "list" -> "リスト")
}

// ------------------------------------------------------------------ 画面の設定・ログイン

final case class ProviderBriefDto(slug: String, name: String, kind: String) derives ConfiguredCodec

final case class ClientConfigDto(
  title: String,
  version: String,
  /** ロゴの URL（使用中のアカウントのグループの上書きを反映） */
  logoUrl: String = "/logo.svg",
  loginMessage: String = "",
  selfRegistration: Boolean = false,
  providers: List[ProviderBriefDto] = Nil,
  certEnabled: Boolean = false,
  passwordRules: List[String] = Nil,
  setupRequired: Boolean = false,
  mailEnabled: Boolean = false,
  /** このホスト名（ドメイン）で管理画面を使えるか */
  adminEnabled: Boolean = true,
  /** このホスト名（ドメイン）でのポータル・個人設定の画面の出し方 */
  screens: DomainScreens = DomainScreens(),
  /** パスキーでログインできる（ログインの画面にボタンを出す） */
  passkeyLogin: Boolean = false,
  /** アカウントを作るときに入力する属性（本人が変更できる必須のもの. このホスト名で必須にしたものを含む. 自分でアカウントを作れるときだけ） */
  signupAttributes: List[AttributeDefDto] = Nil) derives ConfiguredCodec

final case class AppBriefDto(id: UUID,
                             slug: String,
                             name: String,
                             iconUrl: Option[String],
                             launchUrl: Option[String] = None,
                             description: String = "",
                             protocol: String = "oidc") derives ConfiguredCodec

/** ポータルのアプリの並び順（ドラッグで並べ替えたもの）. */
final case class AppOrderReq(appIds: List[UUID]) derives ConfiguredCodec

final case class ScopeDto(name: String, description: String) derives ConfiguredCodec

/** 認可の要求（ログイン・同意・アカウントの選択の画面に出す）. */
final case class AuthRequestDto(id: UUID,
                                app: AppBriefDto,
                                scopes: List[ScopeDto] = Nil,
                                prompt: List[String] = Nil,
                                loginHint: Option[String] = None,
                                /** デバイスフローの確認のとき: 利用者が入力したコード（端末の表示と見比べる） */
                                userCode: Option[String] = None) derives ConfiguredCodec

final case class FlowUserDto(username: String, name: String, avatarUrl: Option[String]) derives ConfiguredCodec

final case class TotpSetupDto(id: UUID, secret: String, uri: String) derives ConfiguredCodec

/**
 * ログインの途中の状態. stage:
 * identify（ユーザー名とパスワード）| mfa（2つ目の要素）| enroll_mfa（認証アプリの登録が必要）| show_recovery（回復コードの表示）|
 * change_password（パスワードの変更が必要）| done（redirect へ移る）
 */
final case class FlowDto(id: UUID,
                         stage: String,
                         user: Option[FlowUserDto] = None,
                         mfaMethods: List[String] = Nil,
                         emailHint: Option[String] = None,
                         emailSent: Boolean = false,
                         totpSetup: Option[TotpSetupDto] = None,
                         recoveryCodes: List[String] = Nil,
                         passwordRules: List[String] = Nil,
                         redirect: Option[String] = None,
                         request: Option[AuthRequestDto] = None,
                         message: Option[String] = None,
                         /** 2段階目で「このブラウザでは省略する」を選べる日数（0 は選べない） */
                         rememberDays: Int = 0,
                         /** attributes の段で入力する属性（本人が変更できる必須のもの）と、今の値 */
                         attributeDefs: List[AttributeDefDto] = Nil,
                         attributes: Json = Json.obj()) derives ConfiguredCodec

/**
 * マジックリンクの発行（サービスから. POST /api/magic-links）. user はユーザー名かメールアドレス.
 * redirectUri・scope・state・nonce・codeChallenge（S256）・responseMode は、リンクを使ったときに作る認可の要求の値.
 * delivery: url（URL を返す）| email（sruru が確認済みのアドレスへ送る）.
 */
final case class MagicLinkReq(user: String,
                              redirectUri: Option[String] = None,
                              scope: Option[String] = None,
                              state: Option[String] = None,
                              nonce: Option[String] = None,
                              codeChallenge: Option[String] = None,
                              codeChallengeMethod: Option[String] = None,
                              responseMode: Option[String] = None,
                              delivery: String = "url") derives ConfiguredCodec

/** マジックリンクの発行の結果. url は delivery = url のときだけ. */
final case class MagicLinkDto(delivery: String, expiresIn: Long, url: Option[String] = None) derives ConfiguredCodec

/** マジックリンクを使う（確認の画面のボタンから）. */
final case class MagicLoginReq(token: String) derives ConfiguredCodec

final case class LoginStartReq(requestId: Option[UUID] = None,
                               returnTo: Option[String] = None,
                               add: Boolean = false,
                               stepUp: Boolean = false)
  derives ConfiguredCodec
final case class PasswordLoginReq(flowId: UUID, username: String, password: String) derives ConfiguredCodec

/** 2つ目の要素. remember: このブラウザでは、しばらく2段階認証を省略する. */
final case class MfaReq(flowId: UUID, method: String, code: String, remember: Boolean = false) derives ConfiguredCodec
final case class FlowReq(flowId: UUID) derives ConfiguredCodec
final case class FlowTotpVerifyReq(flowId: UUID, deviceId: UUID, code: String) derives ConfiguredCodec
final case class FlowPasswordReq(flowId: UUID, password: String) derives ConfiguredCodec
final case class FlowAttributesReq(flowId: UUID, attributes: Json) derives ConfiguredCodec
final case class ForgotReq(username: String) derives ConfiguredCodec
final case class ResetReq(token: String, password: String) derives ConfiguredCodec
final case class RegisterReq(flowId: UUID,
                             username: String,
                             email: String,
                             name: String,
                             password: String,
                             /** 本人が変更できる属性（必須のものは入力が要る） */
                             attributes: Json = Json.obj()) derives ConfiguredCodec
final case class SetupReq(token: String,
                          username: String,
                          name: String,
                          email: String,
                          password: String) derives ConfiguredCodec
final case class SwitchReq(userId: UUID) derives ConfiguredCodec
final case class AccountLogoutReq(userId: Option[UUID] = None) derives ConfiguredCodec
final case class ConsentReq(requestId: UUID, approve: Boolean) derives ConfiguredCodec

/** デバイスフローの確認: 端末に表示されたコードの入力. */
final case class DeviceVerifyReq(userCode: String) derives ConfiguredCodec
final case class RedirectDto(redirect: String) derives ConfiguredCodec

/** このブラウザでログインしているアカウント. */
final case class AccountDto(userId: UUID,
                            username: String,
                            name: String,
                            avatarUrl: Option[String],
                            active: Boolean,
                            authTime: Timestamp)
  derives ConfiguredCodec

/** sbirds のサービスから見たアカウント（sub はそのクライアントに渡す値. allowed はそのアプリを使えるか）. */
final case class SsoAccountDto(sub: String,
                               name: String,
                               email: Option[String],
                               avatarUrl: Option[String],
                               active: Boolean,
                               allowed: Boolean)
  derives ConfiguredCodec

/** active は使用中のアカウントの sub（そのアプリを使えないとき・ログインしていないときは None）. */
final case class SsoAccountsDto(active: Option[String], accounts: List[SsoAccountDto]) derives ConfiguredCodec

// ------------------------------------------------------------------ 自分

final case class TotpDto(id: UUID, name: String, createdAt: Timestamp) derives ConfiguredCodec
final case class MfaStatusDto(totp: List[TotpDto] = Nil,
                              recoveryRemaining: Int = 0,
                              emailAvailable: Boolean = false,
                              required: Boolean = false,
                              /** 本人がメールのコードでの2段階認証を有効にしている */
                              emailEnabled: Boolean = false,
                              /** パスキーを登録できる（ポリシーで許している） */
                              passkeyAvailable: Boolean = false,
                              /** 同じブラウザで2段階認証を省略できる日数（0 は省略しない） */
                              rememberDays: Int = 0)
  derives ConfiguredCodec

final case class MfaEmailReq(enabled: Boolean) derives ConfiguredCodec

/** 登録したパスキー. current は、いま開いているホスト名（rpId）のもの（ほかのホスト名のものは、そこでしか使えない）. */
final case class PasskeyDto(id: UUID,
                            name: String,
                            rpId: String,
                            current: Boolean,
                            createdAt: Timestamp,
                            lastUsedAt: Option[Timestamp] = None,
                            /** 端末の間で同期される（iCloud キーチェーン・Google パスワードマネージャーなど） */
                            synced: Boolean = false) derives ConfiguredCodec

/**
 * ブラウザに渡すパスキーの要求（navigator.credentials.create / get の publicKey. バイト列は base64url）.
 * challengeId は登録のときだけ（登録の結果と一緒に返す）.
 */
final case class PasskeyOptionsDto(publicKey: io.circe.Json, challengeId: Option[UUID] = None) derives ConfiguredCodec

/** パスキーの登録. credential は navigator.credentials.create の結果（バイト列は base64url）. */
final case class PasskeyRegisterReq(challengeId: UUID, name: String, credential: io.circe.Json) derives ConfiguredCodec

/** パスキーでのログイン（パスワードなし）・2つ目の要素. credential は navigator.credentials.get の結果. */
final case class PasskeyLoginReq(flowId: UUID, credential: io.circe.Json, remember: Boolean = false)
  derives ConfiguredCodec

/** 2段階認証を省略しているブラウザ. current は、いま使っているブラウザ. */
final case class TrustedBrowserDto(id: UUID,
                                   userAgent: Option[String],
                                   createdAt: Timestamp,
                                   expiresAt: Timestamp,
                                   lastUsedAt: Option[Timestamp] = None,
                                   current: Boolean = false) derives ConfiguredCodec

final case class AttributeDefDto(key: String,
                                 label: String,
                                 kind: String = "string",
                                 description: String = "",
                                 userEditable: Boolean = false,
                                 required: Boolean = false,
                                 scimPath: Option[String] = None,
                                 sort: Int = 0) derives ConfiguredCodec

final case class MeDto(id: UUID,
                       username: String,
                       name: String,
                       email: Option[String],
                       emailVerified: Boolean,
                       givenName: Option[String],
                       familyName: Option[String],
                       avatarUrl: Option[String],
                       hasOwnAvatar: Boolean,
                       isAdmin: Boolean,
                       groups: List[String],
                       attributes: Json,
                       attributeDefs: List[AttributeDefDto],
                       mfa: MfaStatusDto,
                       passwordSet: Boolean,
                       source: String,
                       locale: Option[String] = None,
                       zoneinfo: Option[String] = None,
                       phoneNumber: Option[String] = None,
                       passwordRules: List[String] = Nil,
                       /** 各サービスに渡しているメールアドレス（確認済みの値. email を変えて確認待ちの間は、以前のアドレス） */
                       verifiedEmail: Option[String] = None,
                       /** 自分でアカウントを削除できるか（ポリシーで許可され、管理者でも外部のディレクトリのアカウントでもない） */
                       canDeleteSelf: Boolean = false) derives ConfiguredCodec

/** アプリから、利用者の解約を知らせる（sub はそのアプリの ID トークンの sub）. */
final case class AppLeaveReq(sub: String) derives ConfiguredCodec

/**
 * 解約の結果. result は deleted（ユーザーも消した）| unlinked（アプリとのつながりだけ外した）| not_found（該当する利用者がいない）.
 * reasons は unlinked のとき、ユーザーを残した理由（admin・service・managed・other_apps・groups）.
 */
final case class AppLeaveDto(result: String, reasons: List[String] = Nil) derives ConfiguredCodec

/** 自分のアカウントを削除する. 確認のため、自分のユーザー名を入れる. */
final case class DeleteMeReq(username: String) derives ConfiguredCodec

final case class MeUpdateReq(name: String,
                             givenName: Option[String] = None,
                             familyName: Option[String] = None,
                             email: Option[String] = None,
                             attributes: Json = Json.obj(),
                             locale: Option[String] = None,
                             zoneinfo: Option[String] = None,
                             phoneNumber: Option[String] = None)
  derives ConfiguredCodec

final case class PasswordChangeReq(current: String, next: String) derives ConfiguredCodec
final case class TotpVerifyReq(id: UUID, code: String, name: String = "認証アプリ") derives ConfiguredCodec
final case class RecoveryCodesDto(codes: List[String]) derives ConfiguredCodec

final case class LoginSessionDto(id: UUID,
                                 ip: Option[String],
                                 userAgent: Option[String],
                                 createdAt: Timestamp,
                                 lastSeenAt: Timestamp,
                                 amr: List[String],
                                 current: Boolean) derives ConfiguredCodec

final case class ApiTokenDto(id: UUID,
                             name: String,
                             prefix: String,
                             scopes: List[String],
                             expiresAt: Option[Timestamp],
                             lastUsedAt: Option[Timestamp],
                             createdAt: Timestamp,
                             owner: Option[UserBrief] = None,
                             oauthClient: Option[String] = None)
  derives ConfiguredCodec

/** OAuth で連携しているサービス（兄弟のサービス. 利用者の権限で、許したスコープの範囲だけを使う）. */
final case class OAuthGrantDto(clientId: String,
                               name: String,
                               scopes: List[String],
                               createdAt: Timestamp,
                               lastUsedAt: Option[Timestamp])
  derives ConfiguredCodec
final case class TokenReq(name: String,
                          scopes: List[String],
                          days: Option[Int] = None,
                          userId: Option[UUID] = None) derives ConfiguredCodec
final case class CreatedTokenDto(token: String, info: ApiTokenDto) derives ConfiguredCodec

final case class UserCertDto(id: UUID,
                             fingerprint: String,
                             subject: String,
                             issuer: String,
                             notAfter: Timestamp,
                             createdAt: Timestamp)
  derives ConfiguredCodec
final case class CertReq(pem: String) derives ConfiguredCodec

final case class ConsentDto(app: AppBriefDto, scopes: List[String], createdAt: Timestamp) derives ConfiguredCodec

// ------------------------------------------------------------------ 管理: ユーザー・グループ

final case class UserBrief(id: UUID,
                           username: String,
                           name: String,
                           avatarUrl: Option[String] = None) derives ConfiguredCodec
final case class GroupBrief(id: UUID, name: String) derives ConfiguredCodec

// 引数が多く scalafmt の探索が上限を超えるため、この定義だけは手で（( の位置にそろえて）並べる
// format: off
final case class UserDto(id: UUID,
                         username: String,
                         name: String,
                         email: Option[String] = None,
                         emailVerified: Boolean = false,
                         givenName: Option[String] = None,
                         familyName: Option[String] = None,
                         avatarUrl: Option[String] = None,
                         isAdmin: Boolean = false,
                         effectiveAdmin: Boolean = false,
                         isService: Boolean = false,
                         disabled: Boolean = false,
                         locked: Boolean = false,
                         lockedUntil: Option[Timestamp] = None,
                         failedAttempts: Int = 0,
                         attributes: Json = Json.obj(),
                         source: String = "local",
                         externalId: Option[String] = None,
                         groups: List[GroupBrief] = Nil,
                         directGroups: List[UUID] = Nil,
                         mfaEnabled: Boolean = false,
                         passwordSet: Boolean = false,
                         mustChangePassword: Boolean = false,
                         locale: Option[String] = None,
                         zoneinfo: Option[String] = None,
                         phoneNumber: Option[String] = None,
                         createdAt: Option[Timestamp] = None,
                         updatedAt: Option[Timestamp] = None,
                         lastLoginAt: Option[Timestamp] = None,
                         /** 各サービスに渡しているメールアドレス（確認済みの値. email を変えて確認待ちの間は、以前のアドレス） */
                         verifiedEmail: Option[String] = None) derives ConfiguredCodec
// format: on

final case class UserListDto(users: List[UserDto], total: Int) derives ConfiguredCodec

final case class UserReq(username: String,
                         name: String,
                         email: Option[String] = None,
                         emailVerified: Boolean = false,
                         givenName: Option[String] = None,
                         familyName: Option[String] = None,
                         isAdmin: Boolean = false,
                         isService: Boolean = false,
                         disabled: Boolean = false,
                         mustChangePassword: Boolean = false,
                         attributes: Json = Json.obj(),
                         password: Option[String] = None,
                         groupIds: Option[List[UUID]] = None,
                         locale: Option[String] = None,
                         zoneinfo: Option[String] = None,
                         phoneNumber: Option[String] = None,
                         /** 移行のための取り込み: ほかのシステムのハッシュ（bcrypt・Argon2id）. 作成のときだけ. password とは同時に指定できない */
                         passwordHash: Option[String] = None) derives ConfiguredCodec

final case class SetPasswordReq(password: Option[String] = None,
                                mustChange: Boolean = true,
                                sendResetMail: Boolean = false,
                                /** ログインの案内（ログインの URL・ユーザー名・パスワード）を本人にメールで送る. 送ったら、生成したパスワードは返さない */
                                sendInvite: Boolean = false,
                                /** 案内に書くログインの URL のホスト名（登録したドメイン）. 空なら既定のホスト名 */
                                domain: String = "") derives ConfiguredCodec
final case class GeneratedPasswordDto(password: Option[String]) derives ConfiguredCodec

/** CSV でのユーザーの一括登録. dryRun なら確かめるだけで、登録しない. */
final case class UserImportReq(csv: String,
                               dryRun: Boolean = true,
                               /** 次のログインでパスワードを変更させる */
                               mustChange: Boolean = true,
                               /** ログインの案内をメールで送る（メールアドレスのない行は誤り） */
                               sendInvite: Boolean = false,
                               domain: String = "") derives ConfiguredCodec
final case class UserImportRowDto(line: Int,
                                  username: String,
                                  name: String = "",
                                  email: Option[String] = None,
                                  groups: List[String] = Nil,
                                  /** 誤り（空なら登録できる・登録した） */
                                  error: String = "",
                                  userId: Option[UUID] = None,
                                  /** 生成したパスワード（案内のメールを送らなかったときだけ. 一度だけ返す） */
                                  password: Option[String] = None) derives ConfiguredCodec
final case class UserImportDto(rows: List[UserImportRowDto], done: Boolean) derives ConfiguredCodec

final case class UserDetailDto(user: UserDto,
                               sessions: List[LoginSessionDto],
                               tokens: List[ApiTokenDto],
                               certs: List[UserCertDto],
                               identities: List[IdentityDto],
                               consents: List[ConsentDto]) derives ConfiguredCodec
final case class IdentityDto(providerId: UUID,
                             providerName: String,
                             subject: String,
                             email: Option[String],
                             lastLoginAt: Option[Timestamp])
  derives ConfiguredCodec

final case class GroupDto(
  id: UUID,
  name: String,
  description: String = "",
  parentIds: List[UUID] = Nil,
  attributes: Json = Json.obj(),
  isAdmin: Boolean = false,
  rule: Option[Json] = None,
  source: String = "local",
  externalId: Option[String] = None,
  memberCount: Int = 0,
  createdAt: Option[Timestamp] = None,
  /** 優先度（大きいほど優先. 表示の上書きが重なったときに使う） */
  priority: Int = 0,
  /** ポリシーの上書き */
  policy: GroupPolicy = GroupPolicy()) derives ConfiguredCodec

final case class GroupReq(name: String,
                          description: String = "",
                          parentIds: List[UUID] = Nil,
                          attributes: Json = Json.obj(),
                          isAdmin: Boolean = false,
                          rule: Option[Json] = None,
                          priority: Int = 0,
                          policy: GroupPolicy = GroupPolicy()) derives ConfiguredCodec

/** ドメイン（sruru にアクセスするホスト名）と、そのポリシーの上書き. */
final case class DomainDto(
  id: UUID,
  /** ホスト名（host か host:port） */
  host: String,
  note: String = "",
  policy: DomainPolicy = DomainPolicy(),
  /** このドメインの公開 URL（issuer） */
  url: String = "") derives ConfiguredCodec

final case class DomainReq(host: String, note: String = "", policy: DomainPolicy = DomainPolicy())
  derives ConfiguredCodec

/** ドメインの一覧. primaryUrl は既定のホスト名（PUBLIC_URL）、current はいま開いているドメインの ID（既定なら None）. */
final case class DomainsDto(primaryUrl: String, current: Option[UUID], domains: List[DomainDto])
  derives ConfiguredCodec

final case class GroupMembersDto(direct: List[UserBrief],
                                 dynamic: List[UserBrief],
                                 effective: Int) derives ConfiguredCodec
final case class MembersReq(userIds: List[UUID]) derives ConfiguredCodec

// ------------------------------------------------------------------ 管理: アプリケーション

final case class MappingDto(name: String,
                            expression: String,
                            scope: Option[String] = None,
                            friendlyName: Option[String] = None,
                            multi: Boolean = false) derives ConfiguredCodec

final case class OidcDto(clientId: String = "",
                         confidential: Boolean = true,
                         redirectUris: List[String] = Nil,
                         postLogoutRedirectUris: List[String] = Nil,
                         grantTypes: List[String] = List("authorization_code", "refresh_token"),
                         scopes: List[String] = List("openid", "profile", "email", "groups", "offline_access"),
                         consent: String = "implicit",
                         subMode: String = "id",
                         signingAlg: String = "RS256",
                         accessTokenTtl: Int = 3600,
                         idTokenTtl: Int = 3600,
                         refreshTokenTtl: Int = 2592000,
                         includeGroups: Boolean = true,
                         backchannelLogoutUri: Option[String] = None,
                         includeAppNames: Boolean = false,
                         magicLinks: Boolean = false,
                         userUpdateUri: Option[String] = None) derives ConfiguredCodec

final case class SamlDto(
  entityId: String = "",
  acsUrl: String = "",
  acsBinding: String = "post",
  sloUrl: Option[String] = None,
  nameIdFormat: String = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
  nameIdExpr: String = "{{user.email}}",
  signResponse: Boolean = true,
  signAssertion: Boolean = true,
  spCertificate: Option[String] = None,
  wantSignedRequests: Boolean = false,
  sessionTtl: Int = 28800) derives ConfiguredCodec

final case class AppDto(id: UUID,
                        slug: String,
                        name: String,
                        description: String = "",
                        protocol: String = "oidc",
                        enabled: Boolean = true,
                        launchUrl: Option[String] = None,
                        showInPortal: Boolean = true,
                        iconUrl: Option[String] = None,
                        requireMfa: Boolean = false,
                        ipAllow: List[String] = Nil,
                        restrictAccess: Boolean = false,
                        accessGroups: List[UUID] = Nil,
                        mappings: List[MappingDto] = Nil,
                        oidc: Option[OidcDto] = None,
                        saml: Option[SamlDto] = None,
                        createdAt: Option[Timestamp] = None,
                        mcpResource: Option[String] = None,
                        avatarSync: Boolean = true,
                        directoryUsers: Boolean = true,
                        directoryGroups: Boolean = true) derives ConfiguredCodec

final case class AppReq(slug: String,
                        name: String,
                        description: String = "",
                        protocol: String = "oidc",
                        enabled: Boolean = true,
                        launchUrl: Option[String] = None,
                        showInPortal: Boolean = true,
                        requireMfa: Boolean = false,
                        ipAllow: List[String] = Nil,
                        restrictAccess: Boolean = false,
                        accessGroups: List[UUID] = Nil,
                        mappings: List[MappingDto] = Nil,
                        oidc: Option[OidcDto] = None,
                        saml: Option[SamlDto] = None,
                        /** MCP のリソースの URL（https://…/mcp） */
                        mcpResource: Option[String] = None,
                        /** アイコンを sruru と連携する */
                        avatarSync: Boolean = true,
                        /** このアプリのサーバーから、使える利用者・グループの名前を探せるか */
                        directoryUsers: Boolean = true,
                        directoryGroups: Boolean = true) derives ConfiguredCodec

final case class AppCreatedDto(app: AppDto, clientSecret: Option[String] = None) derives ConfiguredCodec
final case class SecretDto(clientSecret: Option[String]) derives ConfiguredCodec

/**
 * アプリへの利用者の情報の変更の知らせの状態（管理画面）. failures: 続けて失敗した回数. pausedUntil: この時刻まで送らない
 * （続けて失敗したため一時的に止めている）. pending: 送信待ちの件数.
 */
final case class AppNotifyStatusDto(failures: Int,
                                    pausedUntil: Option[Timestamp],
                                    lastError: Option[String],
                                    lastFailureAt: Option[Timestamp],
                                    pending: Int) derives ConfiguredCodec
final case class PreviewReq(userId: UUID) derives ConfiguredCodec

/** この IdP の接続情報（アプリの登録の画面に出す）. */
final case class IdpInfoDto(issuer: String,
                            discovery: String,
                            jwksUri: String,
                            authorizationEndpoint: String,
                            tokenEndpoint: String,
                            userinfoEndpoint: String,
                            endSessionEndpoint: String,
                            samlEntityId: String,
                            samlMetadata: String,
                            samlSsoUrl: String,
                            samlSloUrl: String,
                            samlCertificate: String,
                            scimBase: String,
                            mcpUrl: String) derives ConfiguredCodec

// ------------------------------------------------------------------ 管理: 外部 IdP・証明書・鍵・監査ログ

final case class FederationDto(id: UUID,
                               slug: String,
                               kind: String,
                               name: String,
                               enabled: Boolean = true,
                               issuer: String = "",
                               clientId: String = "",
                               hasSecret: Boolean = false,
                               scopes: String = "openid profile email",
                               subjectClaim: String = "sub",
                               jit: Boolean = true,
                               linkByEmail: Boolean = false,
                               allowedDomains: List[String] = Nil,
                               defaultGroups: List[UUID] = Nil,
                               trustMfa: Boolean = false,
                               trustEmail: Boolean = false,
                               syncEnabled: Boolean = false,
                               syncConfig: Json = Json.obj(),
                               syncIntervalMin: Int = 60,
                               lastSyncAt: Option[Timestamp] = None,
                               lastSyncResult: Option[String] = None,
                               callbackUrl: String = "") derives ConfiguredCodec

final case class FederationReq(slug: String,
                               kind: String,
                               name: String,
                               enabled: Boolean = true,
                               issuer: String = "",
                               clientId: String = "",
                               clientSecret: Option[String] = None,
                               scopes: String = "openid profile email",
                               subjectClaim: String = "sub",
                               jit: Boolean = true,
                               linkByEmail: Boolean = false,
                               allowedDomains: List[String] = Nil,
                               defaultGroups: List[UUID] = Nil,
                               trustMfa: Boolean = false,
                               trustEmail: Boolean = false,
                               syncEnabled: Boolean = false,
                               syncConfig: Option[Json] = None,
                               syncIntervalMin: Int = 60) derives ConfiguredCodec

final case class CertAuthorityDto(id: UUID,
                                  name: String,
                                  subject: String,
                                  notAfter: Option[Timestamp],
                                  enabled: Boolean,
                                  createdAt: Timestamp)
  derives ConfiguredCodec
final case class CertAuthorityReq(name: String, pem: String) derives ConfiguredCodec

final case class KeyDto(kid: String,
                        alg: String,
                        active: Boolean,
                        createdAt: Timestamp,
                        retiredAt: Option[Timestamp]) derives ConfiguredCodec

final case class AuditDto(id: Long,
                          at: Timestamp,
                          actorId: Option[UUID],
                          actorName: Option[String],
                          via: String,
                          action: String,
                          targetType: Option[String],
                          targetId: Option[String],
                          targetName: Option[String],
                          ip: Option[String],
                          userAgent: Option[String],
                          success: Boolean,
                          detail: Json) derives ConfiguredCodec

final case class AuditListDto(items: List[AuditDto], total: Int) derives ConfiguredCodec
final case class AuditVerifyDto(checked: Long, brokenAt: Option[Long]) derives ConfiguredCodec

final case class DashboardDto(users: Int,
                              disabledUsers: Int,
                              lockedUsers: Int,
                              groups: Int,
                              apps: Int,
                              loginsToday: Int,
                              failuresToday: Int,
                              mfaUsers: Int,
                              recentFailures: List[AuditDto] = Nil) derives ConfiguredCodec

final case class SyncResultDto(message: String) derives ConfiguredCodec

/** グループごとのアプリケーションの表示名の上書き（所属するグループのうち優先度の大きいものが使われる）. */
final case class AppGroupNameDto(
  groupId: UUID,
  groupName: String = "",
  /** 表示名（空なら上書きしない） */
  name: String = "",
  /** ロゴ（brand_logos の ID. なければ上書きしない） */
  logo: Option[String] = None) derives ConfiguredCodec

final case class AppGroupNamesReq(items: List[AppGroupNameDto]) derives ConfiguredCodec

/** ドメイン（ホスト名）ごとのアプリケーションの基本設定の上書き. None の項目はアプリケーションの値のまま. */
final case class AppDomainOverrideDto(
  domainId: UUID,
  host: String = "",
  name: Option[String] = None,
  description: Option[String] = None,
  /** ロゴ（brand_logos の ID） */
  logo: Option[String] = None,
  enabled: Option[Boolean] = None,
  showInPortal: Option[Boolean] = None) derives ConfiguredCodec

final case class AppDomainOverridesReq(items: List[AppDomainOverrideDto]) derives ConfiguredCodec

/** グループのポリシーを編集できる人（管理者が付与する）. */
final case class PolicyEditorsDto(users: List[UserBrief] = Nil, groups: List[GroupBrief] = Nil) derives ConfiguredCodec

final case class PolicyEditorsReq(userIds: List[UUID] = Nil, groupIds: List[UUID] = Nil) derives ConfiguredCodec

/** ポリシーの編集を任されたグループと、そのポリシー. */
final case class DelegatedGroupDto(id: UUID,
                                   name: String,
                                   description: String = "",
                                   policy: GroupPolicy = GroupPolicy()) derives ConfiguredCodec

final case class DelegatedPolicyReq(policy: GroupPolicy) derives ConfiguredCodec
