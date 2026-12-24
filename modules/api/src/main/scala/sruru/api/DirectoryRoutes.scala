package sruru.api

import cats.effect.*
import cats.syntax.all.*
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
                            audit: AuditService,
                            val auth: SessionAuth,
                            protected val cfg: ApiConfig) extends RouteSupport with OAuthEndpoint {
  import DirectoryRoutes.*

  private val MaxLimit = 50
  private val access = new UserAccess(apps, groups)

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "api" / "directory" / "users" => getUsers(req)
    case req @ GET -> Root / "api" / "directory" / "groups" => getGroups(req)
    case req @ POST -> Root / "api" / "directory" / "status" => postStatus(req)
    case req @ GET -> Root / "api" / "directory" / "settings" => getSettings(req)
    case req @ PUT -> Root / "api" / "directory" / "avatar" => putAvatar(req)
    case req @ DELETE -> Root / "api" / "directory" / "avatar" => deleteAvatar(req)
  }

  /** アプリの設定で止めていれば断る（directoryUsers. サービスの側は、知っている人だけを候補にする）. */
  private def getUsers(req: Request[IO]): IO[Response[IO]] =
    withClient(req) { (app, oc) =>
      if !app.directoryUsers then err(ErrorCode.DirectoryUsersOff)
      else
        for {
          groups <- if app.restrictAccess then apps.accessGroups(app.id).map(Some(_)) else IO.pure(None)
          found <- groups match {
            case Some(Nil) => IO.pure(Nil) // 制限しているのに許したグループがない = だれも使えない
            case gs => users.directory(gs, param(req, "q").getOrElse(""), limit(req))
          }
          res <- Ok(Json.obj("users" -> found.map(u =>
            Json.obj("sub" -> Claims.sub(u, oc).asJson, "name" -> u.name.asJson, "email" -> u.verifiedEmail.asJson)
          ).asJson))
        } yield res
    }

  /** 名前に q を含むグループ（大文字小文字は区別しない. q が空ならすべて）を、名前の順に limit 件まで. アプリの設定で止めていれば断る. */
  private def getGroups(req: Request[IO]): IO[Response[IO]] =
    withClient(req) { (app, _) =>
      val q = param(req, "q").getOrElse("").trim.toLowerCase
      if !app.directoryGroups then err(ErrorCode.DirectoryGroupsOff)
      else
        groups.all.flatMap { gs =>
          val found = gs.filter(g => q.isEmpty || g.name.toLowerCase.contains(q)).take(limit(req))
          Ok(Json.obj("groups" -> found.map(g => Json.obj("name" -> g.name.asJson)).asJson))
        }
    }

  private def limit(req: Request[IO]): Int =
    param(req, "limit").flatMap(_.toIntOption).fold(10)(n => math.max(1, math.min(MaxLimit, n)))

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

  /**
   * このアプリケーションの連携の設定（avatarSync: アイコンを sruru と連携する. directoryUsers・directoryGroups: 利用者・グループを探せる）.
   * サービスは数分ごとに読み直す.
   */
  private def getSettings(req: Request[IO]): IO[Response[IO]] =
    withClient(req)((app, _) =>
      Ok(Json.obj(
        "avatarSync" -> app.avatarSync.asJson,
        "directoryUsers" -> app.directoryUsers.asJson,
        "directoryGroups" -> app.directoryGroups.asJson
      ))
    )

  /**
   * アイコンの連携: サービスで利用者が上げたアイコンを、その人の sruru のアイコンにする（?sub=. 本文は画像）.
   * 連携を有効にしたアプリだけ. 相手はこのアプリを使える人だけ（sub はこのクライアントの subMode で解く）.
   */
  private def putAvatar(req: Request[IO]): IO[Response[IO]] =
    withAvatarUser(req)((app, u) =>
      Conv.readImage(req, cfg.maxAvatarBytes).flatMap {
        case Left(e) => err(ErrorCode.InvalidInput, e)
        case Right(img) =>
          users.setAvatar(u.id, Some(img)) *> audited(req, app, u, "user.avatar.update") *> NoContent()
      }
    )

  /** アイコンの連携: その人の sruru のアイコンを外す（代わりの画像か、頭文字に戻る）. */
  private def deleteAvatar(req: Request[IO]): IO[Response[IO]] =
    withAvatarUser(req)((app, u) =>
      users.setAvatar(u.id, None) *> audited(req, app, u, "user.avatar.remove") *> NoContent()
    )

  /** 連携のアプリが変えたことを、どのアプリかと一緒に残す. */
  private def audited(req: Request[IO], app: Application, u: User, action: String): IO[Unit] =
    auth.reqCtx(req).flatMap(c =>
      audit.log(c, None, "api", action, audit.userTarget(u), detail = Json.obj("application" -> app.slug.asJson))
    )

  private def withAvatarUser(req: Request[IO])(f: (Application, User) => IO[Response[IO]]): IO[Response[IO]] =
    withClient(req) { (app, oc) =>
      if !app.avatarSync then err(ErrorCode.DirectoryAvatarSyncOff)
      else
        param(req, "sub").filter(_.nonEmpty) match {
          case None => err(ErrorCode.InvalidInput, "sub がありません")
          case Some(sub) =>
            for {
              found <- users.subCandidates(List(sub))
              user = found.find(u => Claims.sub(u, oc) == sub)
              usable <- user.flatTraverse(u =>
                access.checkMany(List(u), app, oc).map(_.get(u.id).collect { case Right(_) => u })
              )
              res <- usable.fold(err(ErrorCode.DirectoryUserNotFound))(f(app, _))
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
