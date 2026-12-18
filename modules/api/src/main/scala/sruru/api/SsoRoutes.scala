package sruru.api

import cats.effect.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.typelevel.ci.*
import sruru.core.*
import sruru.db.*
import sruru.shared.*

/**
 * sbirds のサービスの画面から呼ぶ、アカウントの確認.
 * サービスは、自分のログインと sruru で使用中のアカウントが違えば入り直し（login_hint を付けて認可へ）、
 * ヘッダーのメニューでアカウントを切り替えられるようにする.
 *
 * ヘッダーのアプリの切り替え（/api/sso/apps）には、使用中のアカウントがポータルで使えるアプリを返す.
 *
 * Cookie を付けた、別のオリジンからの GET（単純リクエスト）. そのクライアントのリダイレクト URI のオリジンにだけ応答を読ませる.
 */
final class SsoRoutes(apps: AppStore, accounts: SsoAccounts, policies: PolicyService, val auth: SessionAuth)
  extends RouteSupport {

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "api" / "sso" / "accounts" => getSsoAccounts(req)
    case req @ GET -> Root / "api" / "sso" / "apps" => getSsoApps(req)
  }

  private def getSsoAccounts(req: Request[IO]): IO[Response[IO]] =
    forClient(req)((app, c) =>
      auth.browser(req).flatMap {
        case None => IO.pure(SsoAccountsDto(None, Nil))
        case Some(bs) => policies.get.flatMap(p => accounts.list(bs, app, c, p))
      }.flatMap(Ok(_))
    )

  private def getSsoApps(req: Request[IO]): IO[Response[IO]] =
    forClient(req)((_, _) =>
      auth.browser(req).flatMap(_.fold(IO.pure(List.empty[AppBriefDto]))(accounts.apps)).flatMap(Ok(_))
    )

  /** client_id のクライアントの画面からの要求だけを受け、そのオリジンに応答を読ませる. */
  private def forClient(req: Request[IO])(f: (Application, OidcClientConfig) => IO[Response[IO]]): IO[Response[IO]] = {
    val origin = req.headers.get(ci"Origin").map(_.head.value)
    req.params.get("client_id").fold(err(ErrorCode.SsoClientUnknown)) { cid =>
      apps.byClientId(cid).flatMap {
        case None => err(ErrorCode.SsoClientUnknown)
        // 画面（別のオリジン）からは、登録したオリジンのときだけ. 同じオリジン（Origin なし）は、そのまま返す
        case Some((_, c)) if origin.exists(o => !SsoAccounts.allowedOrigin(c, o)) => err(ErrorCode.SsoOriginNotAllowed)
        case Some((app, c)) =>
          f(app, c).map(r =>
            origin.fold(r)(o =>
              r.putHeaders(
                "Access-Control-Allow-Origin" -> o,
                "Access-Control-Allow-Credentials" -> "true",
                "Vary" -> "Origin"
              )
            ).putHeaders("Cache-Control" -> "no-store")
          )
      }
    }
  }
}
