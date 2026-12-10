package sruru.api

import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.http4s.headers.`WWW-Authenticate`
import sruru.core.*
import sruru.db.*
import sruru.shared.*

/**
 * アプリから「この利用者がアプリを解約した」を受け取る. クライアントの認証は Authorization: Basic（機密クライアントだけ）.
 * そのアプリとのつながり（トークン・連携・同意・利用の記録）を外し、ほかに sruru を使う理由がなければユーザーも消す
 * （判定は AppLeave.keepReasons）. sub はそのクライアントの ID トークンと同じ値（subMode に従う）. 同じ要求を繰り返してもよい.
 */
final class AppLeaveRoutes(dir: Directory,
                           protected val apps: AppStore,
                           tokens: TokenStore,
                           oauth: OAuthStore,
                           audit: AuditService,
                           val auth: SessionAuth,
                           protected val cfg: ApiConfig) extends RouteSupport with OAuthEndpoint {

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ POST -> Root / "api" / "apps" / "leave" => postLeave(req)
  }

  private def postLeave(req: Request[IO]): IO[Response[IO]] =
    clientAuth(req, Map.empty).flatMap {
      case Right((app, oc)) if !oc.isPublic =>
        body[AppLeaveReq](req) { r =>
          bySub(oc, r.sub.trim).flatMap {
            case None => okResult(AppLeaveDto("not_found"))
            case Some(u) => leave(req, app, oc, u).flatMap(okResult)
          }
        }
      case Right(_) => err(ErrorCode.AppLeaveNotAllowed)
      case Left(_) =>
        err(ErrorCode.DirectoryClientAuthFailed).map(_.putHeaders(`WWW-Authenticate`(Challenge("Basic", "sruru"))))
    }

  private def okResult(d: AppLeaveDto): IO[Response[IO]] = Ok(d.asJson).map(_.putHeaders("Cache-Control" -> "no-store"))

  /** sub（クライアントの subMode に従う値）から利用者を探す. 見つからない・決まらないなら None. */
  private def bySub(oc: OidcClientConfig, sub: String): IO[Option[User]] =
    if sub.isEmpty then IO.pure(None)
    else
      (oc.subMode match {
        case "username" => dir.users.byUsername(sub)
        case "email" => dir.users.byVerifiedEmail(sub).map {
            case List(u) => Some(u)
            case _ => None
          }.flatMap(_.fold(byId(sub))(u => IO.pure(Some(u)))) // 確認済みのアドレスがない人の sub は ID
        case _ => byId(sub)
      }).map(_.filter(u => Claims.sub(u, oc) == sub))

  private def byId(sub: String): IO[Option[User]] =
    scala.util.Try(java.util.UUID.fromString(sub)).toOption.flatTraverse(dir.users.find)

  private def leave(req: Request[IO], app: Application, oc: OidcClientConfig, u: User): IO[AppLeaveDto] =
    for {
      _ <- tokens.revokeUser(u.id, Some(app.id))
      _ <- oauth.revoke(u.id, oc.clientId)
      _ <- apps.unlinkUser(u.id, app.id)
      m <- dir.membership(u)
      others <- apps.otherLinkedApps(u.id, app.id)
      own <- apps.accessGroups(app.id)
      groups <- dir.groups.staticGroupIds(u.id)
      reasons = AppLeave.keepReasons(u, dir.isAdmin(u, m), others.size, groups.count(g => !own.contains(g)))
      c <- auth.reqCtx(req)
      detail = Json.obj("application" -> app.slug.asJson, "kept" -> reasons.asJson)
      _ <- audit.log(c, Some(u), "api", "app.leave", audit.userTarget(u), detail = detail)
      _ <-
        if reasons.isEmpty then
          dir.revokeEverything(u, None) *> dir.users.delete(u.id) *>
            audit.log(c, Some(u), "api", "user.delete", audit.userTarget(u), detail = detail)
        else IO.unit
    } yield if reasons.isEmpty then AppLeaveDto("deleted") else AppLeaveDto("unlinked", reasons)
}
