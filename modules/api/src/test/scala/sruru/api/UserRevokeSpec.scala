package sruru.api

import sbirds.db.*
import cats.effect.*
import cats.syntax.all.*
import doobie.implicits.*
import doobie.postgres.implicits.*
import io.circe.Json
import io.circe.parser.parse
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.http4s.client.Client
import org.http4s.headers.Authorization
import org.http4s.implicits.*
import sruru.core.*
import sruru.db.*
import sruru.security.*

import java.nio.charset.StandardCharsets
import java.util.{Base64, UUID}

/**
 * 使えなくなった利用者の知らせ（user-revoked）と、照らし合わせの API（POST /api/directory/status）.
 * DB を使う（TEST_DATABASE_URL がなければ飛ばす）.
 */
class UserRevokeSpec extends DbSuite {

  private val cfg = ApiConfig(publicUrl = "http://localhost:9100", cookieSecure = false)
  private val Secret = "revoke-client-secret-0123456789"

  /** 受け取った JWT（ヘッダーと本文）. */
  final case class Got(header: Json, body: Json) {
    private val c = body.hcursor
    def str(k: String): Option[String] = c.get[String](k).toOption
    def revokedReason: Option[String] =
      c.downField("events").downField(UserUpdateNotifier.RevokedEvent).get[String]("reason").toOption
    def updated: Boolean = c.downField("events").downField(UserUpdateNotifier.Event).succeeded
    def hasClaims: Boolean = c.downField("claims").succeeded
  }

  private final class Env(val xa: doobie.Transactor[IO], got: Ref[IO, List[String]]) {
    val users = new UserStore(xa)
    val apps = new AppStore(xa)
    val groups = new GroupStore(xa)
    val tokens = new TokenStore(xa)
    val box = Secrets.box("sruru-test-secret-0123456789abcdef", Nil)
    val tag: String = UUID.randomUUID().toString.take(8)

    private val http: Client[IO] = Client.fromHttpApp(HttpApp[IO](req =>
      req.as[UrlForm].flatMap(f => got.update(_ ++ f.getFirst("user_update_token").toList)).as(Response[IO](
        Status.NoContent
      ))
    ))

    val keysIO: IO[KeyService] = KeyService.create(tokens, box, "sruru").flatTap(_.ensure)

    def notifier: IO[UserUpdateNotifier] =
      for {
        policies <- PolicyService.create(new SettingsStore(xa))
        keys <- keysIO
        domains <- Domains.create(new DomainStore(xa), policies, cfg)
        dir = new Directory(
          users,
          groups,
          new FactorStore(xa),
          new SessionStore(xa),
          tokens,
          policies,
          new LogoutNotifier(apps, tokens, keys, http, cfg),
          cfg
        )
      } yield new UserUpdateNotifier(
        new UserUpdateStore(xa),
        users,
        apps,
        dir,
        new Claims(dir, apps),
        domains,
        keys,
        http,
        cfg
      )

    /** アプリ（機密クライアント）. */
    def client(consent: String = "implicit",
               subMode: String = "id",
               restrict: Boolean = false,
               uri: Option[String] = Some("https://rp.example.com/auth/user-events"),
               enabled: Boolean = true,
               includeGroups: Boolean = false,
               scopes: List[String] = List("openid", "profile", "email")): IO[(Application, OidcClientConfig)] =
      IO.realTimeInstant.flatMap { now =>
        val id = UUID.randomUUID()
        val slug = "rv-" + id.toString.take(8)
        val a = Application(id, slug, "RP", "", "oidc", enabled, None, false, None, false, Nil, restrict, now, now)
        val c = OidcClientConfig(
          id,
          slug,
          Some(Crypto.sha256(Secret)),
          List("https://rp.example.com/auth/callback"),
          Nil,
          List("authorization_code"),
          scopes,
          consent,
          subMode,
          "RS256",
          300,
          300,
          3600,
          includeGroups,
          None,
          userUpdateUri = uri
        )
        apps.create(a, Some(c), None).map(r => (r.toOption.get, c))
      }

    def user(n: String): IO[User] =
      users.create(NewUser(s"$n-$tag", Some(s"$n-$tag@example.com"), "取り消し 太郎", emailVerified = true))
        .map(_.toOption.get)

    /** そのアプリの送信待ち. */
    def pending(appId: UUID): IO[List[PendingUserUpdate]] =
      sql"""select app_id, user_id, attempts, domain, sub from user_update_outbox where app_id = $appId"""
        .query[PendingUserUpdate].to[List].transact(xa)

    /** そのアプリの送信待ちを送って消し、受け取った JWT を返す. */
    def deliver(n: UserUpdateNotifier, appId: UUID): IO[List[Got]] =
      for {
        ps <- pending(appId)
        _ <- got.set(Nil)
        rs <- ps.traverse(n.send)
        _ = rs.foreach(r => assertEquals(r, OutboxResult.Sent))
        _ <- sql"delete from user_update_outbox where app_id = $appId".update.run.transact(xa)
        ts <- got.get
        keys <- keysIO
        jwks <- keys.publicJwks
      } yield ts.map(t => Got(headerOf(t), Jose.verify(t, jwks).toOption.get))

    def cleanup(appIds: UUID*): IO[Unit] = appIds.toList.traverse_(apps.delete)
  }

  private def headerOf(jwt: String): Json =
    parse(new String(Base64.getUrlDecoder.decode(jwt.takeWhile(_ != '.')), StandardCharsets.UTF_8)).toOption.get

  private def withDb(name: String)(body: Env => IO[Unit]): Unit =
    test(name)(
      if dbCfg.isEmpty then IO(assume(false, "TEST_DATABASE_URL が未設定"))
      else Ref.of[IO, List[String]](Nil).flatMap(r => body(Env(xaFixture(), r)))
    )

  /** 共通の項目（typ・iss・aud・exp・jti・sub）. */
  private def assertCommon(g: Got, clientId: String, sub: String): Unit = {
    assertEquals(g.header.hcursor.get[String]("typ").toOption, Some("secevent+jwt"))
    assertEquals(g.str("iss"), Some(cfg.publicUrl))
    assertEquals(g.str("aud"), Some(clientId))
    assertEquals(g.str("sub"), Some(sub))
    assert(g.str("jti").nonEmpty, g.body)
    val iat = g.body.hcursor.get[Long]("iat").toOption.get
    assertEquals(g.body.hcursor.get[Long]("exp").toOption, Some(iat + 300))
  }

  withDb("無効にすると user-revoked（disabled. claims なし）、有効に戻すと user-updated") { env =>
    for {
      n <- env.notifier
      ac <- env.client(subMode = "username")
      (a, oc) = ac
      u <- env.user("dis")
      _ <- env.apps.touchUsage(u.id, a.id, "")
      _ <- env.users.save(u.copy(disabled = true))
      g1 <- env.deliver(n, a.id)
      _ = assertEquals(g1.size, 1)
      _ = assertCommon(g1.head, oc.clientId, u.username)
      _ = assertEquals(g1.head.revokedReason, Some("disabled"))
      _ = assert(!g1.head.hasClaims, g1.head.body)
      _ = assert(!g1.head.updated, g1.head.body)
      u1 <- env.users.find(u.id).map(_.get)
      _ <- env.users.save(u1.copy(disabled = false))
      g2 <- env.deliver(n, a.id)
      _ = assertEquals(g2.size, 1)
      _ = assertCommon(g2.head, oc.clientId, u.username)
      _ = assert(g2.head.updated, g2.head.body)
      _ = assert(g2.head.hasClaims, g2.head.body)
      _ = assertEquals(g2.head.revokedReason, None)
      _ <- env.cleanup(a.id)
      _ <- env.users.delete(u.id)
    } yield ()
  }

  withDb("アクセスを許すグループから外すと access_removed、戻すと user-updated（直接・動的・アプリの設定）") { env =>
    for {
      n <- env.notifier
      ac <- env.client(restrict = true)
      (a, oc) = ac
      g <- env.groups.create(NewGroup(s"rv-${env.tag}")).map(_.toOption.get)
      other <- env.groups.create(NewGroup(s"rv-o-${env.tag}")).map(_.toOption.get)
      _ <- env.apps.setAccessGroups(a.id, List(g.id))
      u <- env.user("acc")
      _ <- env.groups.addMember(g.id, u.id)
      _ <- env.apps.touchUsage(u.id, a.id, "")
      _ <- env.deliver(n, a.id)
      // 直接のメンバーから外す
      _ <- env.groups.removeMember(g.id, u.id)
      g1 <- env.deliver(n, a.id)
      _ = assertEquals(g1.map(_.revokedReason), List(Some("access_removed")))
      _ = assertCommon(g1.head, oc.clientId, u.id.toString)
      _ = assert(!g1.head.hasClaims, g1.head.body)
      // 関係の無いグループの出入りでは積まない
      _ <- env.groups.addMember(other.id, u.id)
      p0 <- env.pending(a.id)
      _ = assertEquals(p0, Nil)
      // まとめて置き換える（setMembers）で戻す
      _ <- env.groups.setMembers(g.id, List(u.id))
      g2 <- env.deliver(n, a.id)
      _ = assertEquals(g2.map(_.updated), List(true))
      // 動的なメンバー（グループ1つ分の計算し直し）
      _ <- env.groups.setMembers(g.id, Nil)
      _ <- env.groups.setDynamicForGroup(g.id, List(u.id))
      g3 <- env.deliver(n, a.id)
      _ = assertEquals(g3.map(_.updated), List(true))
      _ <- env.groups.setDynamicForGroup(g.id, Nil)
      g4 <- env.deliver(n, a.id)
      _ = assertEquals(g4.map(_.revokedReason), List(Some("access_removed")))
      // 動的なメンバー（利用者1人分の計算し直し）
      _ <- env.groups.setDynamicForUser(u.id, List(g.id))
      g5 <- env.deliver(n, a.id)
      _ = assertEquals(g5.map(_.updated), List(true))
      // アプリの許すグループの変更・制限の切り替え
      // 許すグループを空にする（制限しているので、だれも使えない）
      _ <- env.apps.setAccessGroups(a.id, Nil)
      g6 <- env.deliver(n, a.id)
      _ = assertEquals(g6.map(_.revokedReason), List(Some("access_removed")))
      a1 <- env.apps.find(a.id).map(_.get)
      _ <- env.apps.save(a1.copy(restrictAccess = false))
      g7 <- env.deliver(n, a.id)
      _ = assertEquals(g7.map(_.updated), List(true))
      _ <- env.cleanup(a.id)
      _ <- env.groups.delete(g.id)
      _ <- env.groups.delete(other.id)
      _ <- env.users.delete(u.id)
    } yield ()
  }

  withDb("groups を渡すアプリには、制限していなくてもグループの出入り・親の変更を知らせる（groups に同意していない人は除く）") { env =>
    def groupsOf(g: Got): Set[String] =
      g.body.hcursor.downField("claims").get[List[String]]("groups").toOption.getOrElse(Nil).toSet
    for {
      n <- env.notifier
      ac <- env.client(includeGroups = true)
      (a, _) = ac
      // groups のスコープを持つ、同意を求めるクライアント（groups に同意した人・していない人）
      sc <- env.client(consent = "explicit", scopes = List("openid", "profile", "groups"))
      (b, _) = sc
      // groups を渡さないアプリには積まない（今までどおり）
      plain <- env.client()
      parent <- env.groups.create(NewGroup(s"gp-${env.tag}")).map(_.toOption.get)
      child <- env.groups.create(NewGroup(s"gc-${env.tag}")).map(_.toOption.get)
      u <- env.user("grp")
      v <- env.user("grp2")
      _ <- env.apps.putConsent(u.id, b.id, List("openid", "profile", "groups"))
      _ <- env.apps.putConsent(v.id, b.id, List("openid", "profile"))
      _ <- List(u, v).traverse_(x => List(a.id, b.id, plain._1.id).traverse_(id => env.apps.touchUsage(x.id, id, "")))
      // 子グループに入れる
      _ <- env.groups.addMember(child.id, u.id) *> env.groups.addMember(child.id, v.id)
      g1 <- env.deliver(n, a.id)
      _ = assertEquals(g1.size, 2)
      _ = assert(g1.forall(g => g.updated && groupsOf(g)(child.name) && !groupsOf(g)(parent.name)), g1)
      p1 <- env.pending(b.id)
      _ = assertEquals(p1.map(_.userId), List(u.id))
      _ <- env.deliver(n, b.id)
      // 子グループを親の下に付ける: メンバーの groups に親も入る
      c1 <- env.groups.find(child.id).map(_.get)
      _ <- env.groups.save(c1.copy(parentIds = List(parent.id))).map(r => assert(r.isRight, r))
      g2 <- env.deliver(n, a.id)
      _ = assertEquals(g2.size, 2)
      _ = assert(g2.forall(g => groupsOf(g)(child.name) && groupsOf(g)(parent.name)), g2)
      p3 <- env.pending(plain._1.id)
      _ = assertEquals(p3, Nil)
      _ <- env.cleanup(a.id, b.id, plain._1.id)
      _ <- env.groups.delete(child.id) *> env.groups.delete(parent.id)
      _ <- env.users.delete(u.id) *> env.users.delete(v.id)
    } yield ()
  }

  withDb("同意を取り消すと consent_revoked") { env =>
    for {
      n <- env.notifier
      ac <- env.client(consent = "explicit")
      (a, oc) = ac
      u <- env.user("con")
      _ <- env.apps.putConsent(u.id, a.id, List("openid", "profile"))
      _ <- env.apps.touchUsage(u.id, a.id, "")
      _ <- env.apps.deleteConsent(u.id, a.id)
      g1 <- env.deliver(n, a.id)
      _ = assertEquals(g1.map(_.revokedReason), List(Some("consent_revoked")))
      _ = assertCommon(g1.head, oc.clientId, u.id.toString)
      _ <- env.cleanup(a.id)
      _ <- env.users.delete(u.id)
    } yield ()
  }

  withDb("消した人には、積んだときに控えた sub で deleted を送る. 送り先の無い・無効なアプリには送らない") { env =>
    for {
      n <- env.notifier
      ac <- env.client(subMode = "email")
      (a, oc) = ac
      noUri <- env.client(uri = None)
      off <- env.client(enabled = false)
      u <- env.user("del")
      _ <- List(a.id, noUri._1.id, off._1.id).traverse_(id => env.apps.touchUsage(u.id, id, ""))
      _ <- env.users.delete(u.id)
      ps <- env.pending(a.id)
      _ = assertEquals(ps.map(_.sub), List(Some(s"del-${env.tag}@example.com")))
      g1 <- env.deliver(n, a.id)
      _ = assertEquals(g1.map(_.revokedReason), List(Some("deleted")))
      _ = assertCommon(g1.head, oc.clientId, s"del-${env.tag}@example.com")
      _ = assert(!g1.head.hasClaims, g1.head.body)
      // 送り先の無いアプリには積まない. 無効なアプリは積んでも送らない
      p2 <- env.pending(noUri._1.id)
      _ = assertEquals(p2, Nil)
      p3 <- env.pending(off._1.id)
      r3 <- p3.traverse(n.send)
      _ = assert(r3.forall(_.isInstanceOf[OutboxResult.Skip]), r3)
      _ <- env.cleanup(a.id, noUri._1.id, off._1.id)
    } yield ()
  }

  withDb("POST /api/directory/status: active・revoked・unknown を返す. Basic 認証と 500 件の上限") { env =>
    def call(app: HttpApp[IO], id: String, secret: String, body: Json): IO[(Status, Json)] =
      app.run(
        Request[IO](Method.POST, uri"/api/directory/status").withEntity(body)
          .putHeaders(Authorization(BasicCredentials(id, secret)))
      ).flatMap(r => r.as[Json].map(r.status -> _))
    def subs(xs: List[String]): Json = Json.obj("subs" -> xs.asJson)
    for {
      ac <- env.client(subMode = "username", restrict = true)
      (a, oc) = ac
      g <- env.groups.create(NewGroup(s"st-${env.tag}")).map(_.toOption.get)
      _ <- env.apps.setAccessGroups(a.id, List(g.id))
      in <- env.user("st-in")
      out <- env.user("st-out")
      off <- env.user("st-off")
      _ <- env.groups.addMember(g.id, in.id)
      _ <- env.groups.addMember(g.id, off.id)
      _ <- env.users.save(off.copy(disabled = true))
      app = new DirectoryRoutes(env.users, env.groups, env.apps, null, null, cfg).routes.orNotFound
      bad <- call(app, oc.clientId, "wrong", subs(List(in.username)))
      _ = assertEquals(bad._1, Status.Unauthorized)
      tooMany <- call(app, oc.clientId, Secret, subs((0 to DirectoryRoutes.MaxStatusSubs).map(_.toString).toList))
      _ = assertEquals(tooMany._1, Status.BadRequest)
      _ = assertEquals(tooMany._2.hcursor.get[String]("code").toOption, Some(ErrorCode.DirectoryStatusTooMany.code))
      // username のクライアントでは id は sub ではない（unknown）
      ok <-
        call(app, oc.clientId, Secret, subs(List(in.username, out.username, off.username, "nobody", in.id.toString)))
      _ = assertEquals(ok._1, Status.Ok)
      rows = ok._2.hcursor.downField("users").as[List[Json]].toOption.get
      byStatus = rows.map(j =>
        (
          j.hcursor.get[String]("sub").toOption.get,
          j.hcursor.get[String]("status").toOption.get,
          j.hcursor.get[String]("reason").toOption
        )
      )
      _ = assertEquals(
        byStatus,
        List(
          (in.username, "active", None),
          (out.username, "revoked", Some("access_removed")),
          (off.username, "revoked", Some("disabled")),
          ("nobody", "unknown", None),
          (in.id.toString, "unknown", None)
        )
      )
      _ <- env.cleanup(a.id)
      _ <- env.groups.delete(g.id)
      _ <- List(in, out, off).traverse_(u => env.users.delete(u.id))
    } yield ()
  }

  withDb("アイコンの連携: 設定を読み、有効なアプリだけが使える人のアイコンを置き換え・外せる") { env =>
    val png = Array[Byte](0x89.toByte, 'P', 'N', 'G', 13, 10, 26, 10, 0, 0)
    def run(app: HttpApp[IO], id: String, req: Request[IO]): IO[(Status, Json)] =
      app.run(req.putHeaders(Authorization(BasicCredentials(id, Secret)))).flatMap(r =>
        r.as[Json].handleError(_ => Json.Null).map(r.status -> _)
      )
    def put(sub: String): Request[IO] =
      Request[IO](Method.PUT, uri"/api/directory/avatar".withQueryParam("sub", sub)).withEntity(png)
        .withContentType(headers.`Content-Type`(MediaType.image.png))
    def code(j: Json): Option[String] = j.hcursor.get[String]("code").toOption
    for {
      ac <- env.client(subMode = "username", restrict = true)
      (a, oc) = ac
      g <- env.groups.create(NewGroup(s"av-${env.tag}")).map(_.toOption.get)
      _ <- env.apps.setAccessGroups(a.id, List(g.id))
      in <- env.user("av-in")
      out <- env.user("av-out")
      _ <- env.groups.addMember(g.id, in.id)
      stack = new TestStack(env.xa, cfg)
      v <- stack.services()
      app = new DirectoryRoutes(env.users, env.groups, env.apps, v.audit, v.auth, cfg).routes.orNotFound
      // 既定は連携する
      _ = assert(a.avatarSync)
      _ <- env.apps.save(a.copy(avatarSync = false))
      off <- run(app, oc.clientId, Request[IO](Method.GET, uri"/api/directory/settings"))
      _ = assertEquals(off._2.hcursor.get[Boolean]("avatarSync").toOption, Some(false))
      // 連携していないアプリは置けない
      denied <- run(app, oc.clientId, put(in.username))
      _ = assertEquals(code(denied._2), Some(ErrorCode.DirectoryAvatarSyncOff.code))
      _ <- env.apps.save(a.copy(avatarSync = true))
      on <- run(app, oc.clientId, Request[IO](Method.GET, uri"/api/directory/settings"))
      _ = assertEquals(on._2.hcursor.get[Boolean]("avatarSync").toOption, Some(true))
      // 使えない人・知らない人・別の形の sub には置けない
      outside <- run(app, oc.clientId, put(out.username))
      _ = assertEquals(code(outside._2), Some(ErrorCode.DirectoryUserNotFound.code))
      byId <- run(app, oc.clientId, put(in.id.toString))
      _ = assertEquals(code(byId._2), Some(ErrorCode.DirectoryUserNotFound.code))
      ok <- run(app, oc.clientId, put(in.username))
      _ = assertEquals(ok._1, Status.NoContent)
      set <- env.users.find(in.id)
      _ = assert(set.exists(_.hasAvatar))
      gone <-
        run(app, oc.clientId, Request[IO](Method.DELETE, uri"/api/directory/avatar".withQueryParam("sub", in.username)))
      _ = assertEquals(gone._1, Status.NoContent)
      unset <- env.users.find(in.id)
      _ = assert(unset.exists(!_.hasAvatar))
      // どのアプリが変えたかを監査に残す
      log <- stack.auditStore.search(AuditQuery(targetId = Some(in.id.toString))).map(_._1.map(_.action))
      _ = assertEquals(log.filter(_.startsWith("user.avatar.")), List("user.avatar.remove", "user.avatar.update"))
      _ <- env.cleanup(a.id)
      _ <- env.groups.delete(g.id)
      _ <- List(in, out).traverse_(u => env.users.delete(u.id))
    } yield ()
  }
}
