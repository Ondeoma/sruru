package sruru.api

import sbirds.db.*
import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import munit.CatsEffectSuite
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.http4s.client.Client
import org.http4s.headers.Authorization
import org.http4s.implicits.*
import sruru.core.*
import sruru.db.*
import sruru.security.*

import java.util.UUID

/**
 * アプリからの解約の知らせ（POST /api/apps/leave）: アプリとのつながりを外し、ほかに使う理由がなければユーザーも消す.
 * DB を使う（TEST_DATABASE_URL がなければ飛ばす）.
 */
class AppLeaveSpec extends CatsEffectSuite {

  private val dbCfg: Option[DbConfig] = sys.env.get("TEST_DATABASE_URL").map(url =>
    DbConfig(
      url,
      sys.env.getOrElse("TEST_DATABASE_USER", "sruru"),
      sys.env.getOrElse("TEST_DATABASE_PASSWORD", "sruru")
    )
  )

  private val xaFixture = ResourceSuiteLocalFixture(
    "xa",
    dbCfg.fold(Resource.eval(IO.raiseError[doobie.Transactor[IO]](new RuntimeException("no db"))))(c =>
      Resource.eval(Database.migrate(c)) *> Database.transactor(c)
    )
  )

  override def munitFixtures = if dbCfg.isDefined then List(xaFixture) else Nil

  private val cfg = ApiConfig(publicUrl = "http://localhost:9100", cookieSecure = false)

  private final class Env(val xa: doobie.Transactor[IO]) {
    private val http = Client.fromHttpApp[IO](HttpApp.notFound)
    private val box = Secrets.box("sruru-test-secret-0123456789abcdef", Nil)
    val users = new UserStore(xa)
    val groups = new GroupStore(xa)
    val apps = new AppStore(xa)
    private val sessions = new SessionStore(xa)
    private val factors = new FactorStore(xa)
    private val tokens = new TokenStore(xa)
    private val settings = new SettingsStore(xa)

    def routes: IO[HttpApp[IO]] =
      for {
        policies <- PolicyService.create(settings)
        keys <- KeyService.create(tokens, box, "sruru")
      } yield {
        val dir = new Directory(
          users,
          groups,
          factors,
          sessions,
          tokens,
          policies,
          new LogoutNotifier(apps, tokens, keys, http, cfg),
          cfg
        )
        val auth = new SessionAuth(sessions, factors, dir, policies, cfg)
        val audit = new AuditService(new AuditStore(xa))
        new AppLeaveRoutes(dir, apps, tokens, new OAuthStore(xa), audit, auth, cfg).routes.orNotFound
      }

    /** 機密クライアントのアプリ（secret が None なら公開クライアント）. */
    def app(subMode: String = "id",
            secret: Option[String] = Some("s3cret-" + UUID.randomUUID())): IO[(Application, String)] = {
      val now = java.time.Instant.now()
      val id = UUID.randomUUID()
      val slug = "leave-" + id.toString.take(8)
      val a = Application(id, slug, "解約のテスト", "", "oidc", true, None, false, None, false, Nil, false, now, now)
      val c = OidcClientConfig(
        id,
        slug,
        secret.map(Crypto.sha256),
        List("http://localhost/cb"),
        Nil,
        List("authorization_code"),
        List("openid"),
        "implicit",
        subMode,
        "RS256",
        300,
        300,
        3600,
        false,
        None
      )
      apps.create(a, Some(c), None).map(_ => (a, secret.getOrElse("")))
    }

    def user(isAdmin: Boolean = false, source: String = "local"): IO[User] =
      users.create(NewUser(
        "leave-" + UUID.randomUUID().toString.take(8),
        None,
        "解約 太郎",
        isAdmin = isAdmin,
        source = source
      ))
        .map(_.toOption.get)

    def exists(u: User): IO[Boolean] = users.find(u.id).map(_.isDefined)
  }

  private def withDb(name: String)(body: Env => IO[Unit]): Unit =
    test(name)(if dbCfg.isEmpty then IO(assume(false, "TEST_DATABASE_URL が未設定")) else body(Env(xaFixture())))

  private def leave(app: HttpApp[IO], a: Application, secret: String, sub: String): IO[(Status, Json)] =
    app.run(
      Request[IO](Method.POST, uri"/api/apps/leave")
        .withEntity(Json.obj("sub" -> sub.asJson))
        .putHeaders(Authorization(BasicCredentials(a.slug, secret)))
    ).flatMap(r => r.as[Json].map(r.status -> _))

  private def result(j: Json): (String, List[String]) =
    (j.hcursor.get[String]("result").getOrElse(""), j.hcursor.get[List[String]]("reasons").getOrElse(Nil))

  withDb("このアプリだけを使っていた利用者は消え、もう一度呼んでも not_found") { env =>
    for {
      routes <- env.routes
      (a, s) <- env.app()
      u <- env.user()
      _ <- env.apps.touchUsage(u.id, a.id, "")
      r1 <- leave(routes, a, s, u.id.toString)
      gone <- env.exists(u).map(!_)
      r2 <- leave(routes, a, s, u.id.toString)
    } yield {
      assertEquals(r1._1, Status.Ok)
      assertEquals(result(r1._2), ("deleted", Nil))
      assert(gone)
      assertEquals(result(r2._2), ("not_found", Nil))
    }
  }

  withDb("ほかのアプリも使っていれば、このアプリとのつながりだけ外して残す") { env =>
    for {
      routes <- env.routes
      (a, s) <- env.app()
      (b, _) <- env.app()
      u <- env.user()
      _ <- env.apps.touchUsage(u.id, a.id, "")
      _ <- env.apps.touchUsage(u.id, b.id, "")
      r <- leave(routes, a, s, u.id.toString)
      kept <- env.exists(u)
      left <- env.apps.otherLinkedApps(u.id, UUID.randomUUID())
    } yield {
      assertEquals(result(r._2), ("unlinked", List("other_apps")))
      assert(kept)
      assertEquals(left, List(b.id)) // 解約したアプリの記録は消えている
    }
  }

  withDb("管理者・SCIM のアカウント・ほかのグループの人は残し、アプリのアクセス用のグループだけなら消す") { env =>
    for {
      routes <- env.routes
      (a, s) <- env.app()
      admin <- env.user(isAdmin = true)
      scim <- env.user(source = "scim")
      staff <- env.user()
      member <- env.user()
      g <- env.groups.create(NewGroup("staff-" + UUID.randomUUID().toString.take(8))).map(_.toOption.get)
      own <- env.groups.create(NewGroup("members-" + UUID.randomUUID().toString.take(8))).map(_.toOption.get)
      _ <- env.apps.setAccessGroups(a.id, List(own.id))
      _ <- env.groups.addMember(g.id, staff.id)
      _ <- env.groups.addMember(own.id, member.id)
      rs <- List(admin, scim, staff, member).traverse(u => leave(routes, a, s, u.id.toString).map(r => result(r._2)))
      alive <- List(admin, scim, staff, member).traverse(env.exists)
    } yield {
      assertEquals(
        rs,
        List(("unlinked", List("admin")), ("unlinked", List("managed")), ("unlinked", List("groups")), ("deleted", Nil))
      )
      assertEquals(alive, List(true, true, true, false))
    }
  }

  withDb("sub はクライアントの subMode に従う（username）. 合わない値・公開クライアント・違う秘密は受け付けない") { env =>
    for {
      routes <- env.routes
      (a, s) <- env.app(subMode = "username")
      (pub, _) <- env.app(secret = None)
      u <- env.user()
      byId <- leave(routes, a, s, u.id.toString) // username のクライアントに ID を送っても見つからない
      wrong <- leave(routes, a, "wrong-secret", u.username)
      public <- leave(routes, pub, "", u.username)
      ok <- leave(routes, a, s, u.username)
    } yield {
      assertEquals(result(byId._2)._1, "not_found")
      assertEquals(wrong._1, Status.Unauthorized)
      assert(public._1 == Status.Forbidden || public._1 == Status.Unauthorized, public._1)
      assertEquals(result(ok._2), ("deleted", Nil))
    }
  }
}
