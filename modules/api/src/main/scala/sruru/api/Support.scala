package sruru.api

import sbirds.db.*

import cats.effect.*
import sruru.core.*
import sruru.db.*
import sruru.shared.*

import java.time.Instant
import java.util.UUID
import scala.concurrent.duration.*

final case class ApiConfig(publicUrl: String,
                           cookieSecure: Boolean,
                           version: String = "0.1.0",
                           cookieName: String = "sruru_session",
                           maxAvatarBytes: Int = 512 * 1024,
                           devMode: Boolean = false,
                           mailEnabled: Boolean = false,
                           nodeId: String = "node",
                           oauthClients: List[OAuthClient] = Nil,
                           /** マジックリンクの有効期限（分） */
                           magicLinkMinutes: Int = 15,
                           /** 決まったセットアップのトークン（SETUP_TOKEN. 手元かプレビューのときだけ. 無ければ起動のたびに作る） */
                           setupToken: Option[String] = None) {

  private val scheme = publicUrl.takeWhile(_ != ':')

  /** ドメイン（ホスト名. 既定なら空）の公開 URL（末尾の / なし）. スキームは PUBLIC_URL と同じ. */
  def urlOf(domain: String): String = if domain.isEmpty then publicUrl else s"$scheme://$domain"

  /** この要求のホスト名の公開 URL（OIDC の issuer・各種のリンクの元）. 要求の外では PUBLIC_URL. */
  def url: IO[String] = Site.host.map(urlOf)

  def here: IO[Here] = Site.host.map(d => Here(urlOf(d), d))
}

/** サーバーで組み立てる HTML の画面. */
object Html {
  export sbirds.shared.Html.escape
}

/** 処理の結果（失敗は AppError: エラーコードと文言. sbirds.http.Res）. */
export sbirds.http.Res

/** 直近のログイン（本人の重要な変更の前に求める）. */
object RecentAuth {
  val Seconds = 600L
  def recent(p: Principal, now: java.time.Instant): Boolean =
    p.via.isInstanceOf[Via.Web] && p.login.exists(_.authTime.isAfter(now.minusSeconds(Seconds)))
}

/** 要求元（監査ログ・IP 制限に使う）. mfaTrust: 2段階認証を省略するブラウザの Cookie のトークン（複数のアカウントの分）. */
final case class ReqCtx(ip: String, userAgent: Option[String], mfaTrust: List[String] = Nil)

/** 2段階認証を省略するブラウザとして記録したときに、Cookie に入れるトークン. */
final case class MfaTrust(token: String)

object ReqCtx {
  val system: ReqCtx = ReqCtx("-", None)
}

/** API の利用者の認証の経路. */
enum Via {
  case Web(
    browser: BrowserSession,
    login: Login)
  case Token(
    id: UUID,
    scopes: Set[String],
    mcp: Boolean)

  def label: String = this match {
    case Web(_, _) => "web"
    case Token(_, _, true) => "mcp"
    case Token(_, _, false) => "api"
  }
}

/** 認証済みの利用者. isAdmin はグループによる管理者を含む. */
final case class Principal(user: User, membership: Membership, isAdmin: Boolean, via: Via) {
  def id: UUID = user.id
  def canRead: Boolean = via match {
    case Via.Token(_, s, _) => s.contains(TokenScopes.Read) || s.contains(TokenScopes.Write) ||
      s.contains(TokenScopes.Admin)
    case _ => true
  }
  def canWrite: Boolean = via match {
    case Via.Token(_, s, _) => s.contains(TokenScopes.Write) || s.contains(TokenScopes.Admin)
    case _ => true
  }

  /** 管理 API（管理者で、トークンなら admin スコープ）. */
  def canAdmin: Boolean = isAdmin &&
    (via match {
      case Via.Token(_, s, _) => s.contains(TokenScopes.Admin)
      case _ => true
    })
  def canScim: Boolean = isAdmin &&
    (via match {
      case Via.Token(_, s, _) => s.contains(TokenScopes.Scim)
      case _ => false
    })
  def login: Option[Login] = via match {
    case Via.Web(_, l) => Some(l)
    case _ => None
  }
}

/** 時間. */
object Time {
  def now: IO[Instant] = IO.realTimeInstant
}

/** 定期処理（失敗しても止めない）. */
object Loops {
  def every(initial: FiniteDuration, interval: FiniteDuration, code: ErrorCode)(action: IO[Unit]): IO[Nothing] =
    Periodic.run(initial, interval, code)(action)
}
