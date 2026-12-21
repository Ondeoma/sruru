package sruru.api

import cats.effect.*
import io.circe.{Decoder, Json}
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.http4s.headers.`WWW-Authenticate`
import sruru.core.*
import sruru.db.*

/**
 * サービスが、そのサービスを使える利用者を探す（まだログインしたことのない人へ先に共有するときなど）・
 * 知っている利用者がいまも使えるかを照らし合わせる（知らせの取りこぼしに備えて、1日1回など）.
 * クライアントの認証は Authorization: Basic（機密クライアントだけ）. 探して返すのは、アクセスを制限したアプリならアクセスを許したグループの人だけ.
 * sub はそのクライアントの ID トークンと同じ値（subMode に従う）、email は確認済みのアドレスだけ.
 * グループ（groups）は、ID トークンの groups クレームと同じ名前で返す（まだだれもそのグループでログインしていないサービスでも、共有の相手に選べるように）.
 */
final class DirectoryRoutes(users: UserStore,
                            groups: GroupStore,
                            protected val apps: AppStore,
                            val auth: SessionAuth,
                            protected val cfg: ApiConfig) extends RouteSupport with OAuthEndpoint {
  import DirectoryRoutes.*

  private val MaxLimit = 50
  private val access = new UserAccess(apps, groups)

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "api" / "directory" / "users" => getUsers(req)
    case req @ GET -> Root / "api" / "directory" / "groups" => getGroups(req)
    case req @ POST -> Root / "api" / "directory" / "status" => postStatus(req)
  }

  private def getUsers(req: Request[IO]): IO[Response[IO]] =
    withClient(req) { (app, oc) =>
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
      } yield res
    }

  /** 名前に q を含むグループ（大文字小文字は区別しない. q が空ならすべて）を、名前の順に limit 件まで. */
  private def getGroups(req: Request[IO]): IO[Response[IO]] =
    withClient(req) { (_, _) =>
      val q = param(req, "q").getOrElse("").trim.toLowerCase
      val limit = param(req, "limit").flatMap(_.toIntOption).fold(10)(n => math.max(1, math.min(MaxLimit, n)))
      groups.all.flatMap { gs =>
        val found = gs.filter(g => q.isEmpty || g.name.toLowerCase.contains(q)).take(limit)
        Ok(Json.obj("groups" ->
          found.map(g => Json.obj("name" -> g.name.asJson, "description" -> g.description.asJson)).asJson))
      }
    }

  /**
   * 照らし合わせ. sub ごとに active（使える）・revoked（いるが使えない. reason は知らせと同じ）・unknown（その sub の人がいない）.
   * sub はそのクライアントの subMode で解く（候補を読み、Claims.sub が同じ値になる人だけを当てる）.
   */
  private def postStatus(req: Request[IO]): IO[Response[IO]] =
    withClient(req) { (app, oc) =>
      body[StatusReq](req) { r =>
        val subs = r.subs.distinct
        if subs.size > MaxStatusSubs then err(ErrorCode.DirectoryStatusTooMany)
        else
          for {
            found <- users.subCandidates(subs)
            bySub = found.groupBy(u => Claims.sub(u, oc)).collect { case (s, u :: _) => s -> u }
            known = subs.flatMap(bySub.get)
            decided <- access.checkMany(known, app, oc)
            res <- Ok(Json.obj("users" -> subs.map(s =>
              bySub.get(s).flatMap(u => decided.get(u.id)) match {
                case Some(Right(_)) => Json.obj("sub" -> s.asJson, "status" -> "active".asJson)
                case Some(Left(reason)) =>
                  Json.obj("sub" -> s.asJson, "status" -> "revoked".asJson, "reason" -> reason.value.asJson)
                case None => Json.obj("sub" -> s.asJson, "status" -> "unknown".asJson)
              }
            ).asJson))
          } yield res
      }
    }

  /** 機密クライアントの Basic 認証を確かめて f を呼ぶ. 応答は控えさせない. */
  private def withClient(req: Request[IO])(f: (Application, OidcClientConfig) => IO[Response[IO]]): IO[Response[IO]] =
    clientAuth(req, Map.empty).flatMap {
      case Right((app, oc)) if !oc.isPublic => f(app, oc).map(_.putHeaders("Cache-Control" -> "no-store"))
      case Right(_) => err(ErrorCode.DirectoryNotAllowed)
      case Left(_) =>
        err(ErrorCode.DirectoryClientAuthFailed).map(_.putHeaders(`WWW-Authenticate`(Challenge("Basic", "sruru"))))
    }
}

object DirectoryRoutes {

  /** 照らし合わせで一度に問い合わせられる sub の数. */
  val MaxStatusSubs = 500

  final case class StatusReq(subs: List[String]) derives Decoder
}
