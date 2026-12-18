package sruru.api

import cats.effect.*
import cats.syntax.all.*
import sruru.core.*
import sruru.db.*
import sruru.shared.*

import java.net.URI
import scala.util.Try

/**
 * sbirds のサービス（OIDC のクライアント）から見た、このブラウザでログインしているアカウント.
 * sub は、そのクライアントに ID トークンで渡す値（Claims.sub）と同じにする.
 */
final class SsoAccounts(apps: AppStore, sessions: SessionStore, dir: Directory) {

  /** このブラウザでログインしているアカウント（使えないユーザーは除く）. */
  private def logged(bs: BrowserSession): IO[List[User]] =
    Time.now.flatMap(now => sessions.logins(bs.id, now)).flatMap { ls =>
      dir.users.findMany(ls.map(_.userId)).map(us =>
        ls.flatMap(l => us.find(u => u.id == l.userId && !u.disabled && !u.isService))
      )
    }

  private val portalApps = new PortalApps(apps, dir)

  /** 使用中のアカウントがポータルで使えるアプリ（サービスのヘッダーのアプリの切り替え. 使用中のアカウントが無ければ空）. */
  def apps(bs: BrowserSession): IO[List[AppBriefDto]] =
    logged(bs).flatMap(us =>
      us.find(u => bs.activeUser.contains(u.id)).fold(IO.pure(List.empty[AppBriefDto]))(u =>
        dir.membership(u).flatMap(m => portalApps.of(u, m, absolute = true))
      )
    )

  /** アカウントの一覧（使用中のものと、そのアプリを使えるか）. */
  def list(bs: BrowserSession, app: Application, c: OidcClientConfig, p: PoliciesDto): IO[SsoAccountsDto] =
    (logged(bs), apps.accessGroups(app.id)).flatMapN { (us, groups) =>
      us.traverse { u =>
        val allowed =
          if app.restrictAccess then dir.membership(u).map(m => groups.exists(m.ids.contains)) else IO.pure(true)
        allowed.map(ok =>
          SsoAccountDto(
            Claims.sub(u, c),
            u.name,
            u.verifiedEmail,
            dir.pictureUrl(u, p),
            bs.activeUser.contains(u.id),
            ok
          )
        )
      }.map(xs => SsoAccountsDto(xs.find(_.active).filter(_.allowed).map(_.sub), xs))
    }

  /**
   * login_hint が、このブラウザでログインしているアカウントの sub（そのクライアントに渡す値）なら、そのアカウントを使用中にする.
   * サービスの画面でアカウントを切り替えたとき・sruru で使用中のアカウントに合わせて入り直すときに使う.
   */
  def switchByHint(bs: BrowserSession, c: OidcClientConfig, hint: String): IO[Unit] =
    logged(bs).flatMap(us =>
      us.find(u => Claims.sub(u, c) == hint).filterNot(u => bs.activeUser.contains(u.id))
        .traverse_(u => sessions.setActive(bs.id, Some(u.id)))
    )
}

object SsoAccounts {

  /** 応答を読ませてよいオリジン（そのクライアントのリダイレクト URI のオリジン）か. */
  def allowedOrigin(c: OidcClientConfig, origin: String): Boolean =
    c.redirectUris.flatMap(originOf).contains(origin)

  def originOf(url: String): Option[String] =
    Try(URI(url)).toOption.filter(u => u.getScheme != null && u.getHost != null).map { u =>
      val port = if u.getPort == -1 then "" else s":${u.getPort}"
      s"${u.getScheme.toLowerCase}://${u.getHost.toLowerCase}$port"
    }
}
