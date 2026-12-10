package sruru.api

import cats.effect.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.http4s.headers.`WWW-Authenticate`
import sruru.core.*
import sruru.db.*

/**
 * サービスが、そのサービスを使える利用者を探す（まだログインしたことのない人へ先に共有するときなど）.
 * クライアントの認証は Authorization: Basic（機密クライアントだけ）. 返すのは、アクセスを制限したアプリならアクセスを許したグループの人だけ.
 * sub はそのクライアントの ID トークンと同じ値（subMode に従う）、email は確認済みのアドレスだけ.
 */
final class DirectoryRoutes(users: UserStore,
                            protected val apps: AppStore,
                            val auth: SessionAuth,
                            protected val cfg: ApiConfig) extends RouteSupport with OAuthEndpoint {

  private val MaxLimit = 50

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "api" / "directory" / "users" => getUsers(req)
  }

  private def getUsers(req: Request[IO]): IO[Response[IO]] =
    clientAuth(req, Map.empty).flatMap {
      case Right((app, oc)) if !oc.isPublic =>
        val q = param(req, "q").getOrElse("")
        val limit = param(req, "limit").flatMap(_.toIntOption).fold(10)(n => math.max(1, math.min(MaxLimit, n)))
        for {
          groups <- if app.restrictAccess then apps.accessGroups(app.id).map(Some(_)) else IO.pure(None)
          found <- groups match {
            case Some(Nil) => IO.pure(Nil) // 制限しているのに許したグループがない = だれも使えない
            case gs => users.directory(gs, q, limit)
          }
          res <- Ok(Json.obj("users" -> found.map(u =>
            Json.obj("sub" -> Claims.sub(u, oc).asJson, "name" -> u.name.asJson, "email" -> u.verifiedEmail.asJson)
          ).asJson))
        } yield res.putHeaders("Cache-Control" -> "no-store")
      case Right(_) => err(ErrorCode.DirectoryNotAllowed)
      case Left(_) =>
        err(ErrorCode.DirectoryClientAuthFailed).map(_.putHeaders(`WWW-Authenticate`(Challenge("Basic", "sruru"))))
    }
}
