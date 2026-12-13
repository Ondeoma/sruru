package sruru.api

import sbirds.db.*
import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import munit.CatsEffectSuite
import org.http4s.*
import org.http4s.client.Client
import org.http4s.dsl.io.*
import sruru.core.*
import sruru.db.*
import sruru.security.*

import java.time.Instant
import java.util.UUID

/**
 * 利用者の情報が変わったら、使っているアプリへ署名した JWT で知らせる（UserUpdateNotifier）.
 * DB を使う（TEST_DATABASE_URL がなければ飛ばす）.
 */
class UserUpdateSpec extends CatsEffectSuite {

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

  private def withDb(name: String)(body: doobie.Transactor[IO] => IO[Unit]): Unit =
    test(name)(if dbCfg.isEmpty then IO(assume(false, "TEST_DATABASE_URL が未設定")) else body(xaFixture()))

  /** 受け取った本文を控え、status を返す（送り先のアプリの代わり）. */
  private def receiver(got: Ref[IO, List[UrlForm]], status: Ref[IO, Status]): Client[IO] =
    Client.fromHttpApp(HttpApp[IO](req =>
      req.as[UrlForm].flatMap(f => got.update(_ :+ f)) *> status.get.map(Response[IO](_))
    ))

  withDb("名前・属性・確認済みのアドレスが変わったら、使っているアプリへ知らせ、届かなければ送り直す") { xa =>
    val users = new UserStore(xa)
    val apps = new AppStore(xa)
    val tokens = new TokenStore(xa)
    val sessions = new SessionStore(xa)
    val box = Secrets.box("sruru-test-secret-0123456789abcdef", Nil)
    val tag = UUID.randomUUID().toString.take(8)
    val key = "nick_" + tag
    val now = Instant.now()
    val app =
      Application(UUID.randomUUID(), s"rp-$tag", "RP", "", "oidc", true, None, false, None, false, Nil, false, now, now)
    val client = OidcClientConfig(
      app.id,
      s"rp-$tag",
      None,
      Nil,
      Nil,
      List("authorization_code"),
      List("openid", "profile", "email"),
      "implicit",
      "username",
      "RS256",
      300,
      300,
      3600,
      false,
      None,
      userUpdateUri = Some("https://rp.example.com/user-updated")
    )
    for {
      got <- Ref.of[IO, List[UrlForm]](Nil)
      status <- Ref.of[IO, Status](Status.InternalServerError)
      http = receiver(got, status)
      policies <- PolicyService.create(new SettingsStore(xa))
      keys <- KeyService.create(tokens, box, "sruru")
      _ <- keys.ensure
      domains <- Domains.create(new DomainStore(xa), policies, cfg)
      dir = new Directory(
        users,
        new GroupStore(xa),
        new FactorStore(xa),
        sessions,
        tokens,
        policies,
        new LogoutNotifier(apps, tokens, keys, http, cfg),
        cfg
      )
      store = new UserUpdateStore(xa)
      notifier = new UserUpdateNotifier(store, users, apps, dir, new Claims(dir, apps), domains, keys, http, cfg)
      _ <- apps.create(app, Some(client), None)
      _ <- apps.setMappings(
        app.id,
        List(AttrMapping(
          UUID.randomUUID(),
          app.id,
          "nickname",
          s"{{user.attributes.$key}}",
          Some("profile"),
          None,
          false,
          0
        ))
      )
      u0 <- users.create(sruru.db.NewUser(s"upd-$tag", Some(s"upd-$tag@example.com"), "更新 太郎", emailVerified = true))
        .map(_.toOption.get)
      // まだ使っていないアプリには知らせない
      _ <- users.save(u0.copy(name = "更新 次郎"))
      n0 <- pending(xa, app.id)
      _ = assertEquals(n0, 0)

      _ <- apps.touchUsage(u0.id, app.id, "")
      // 渡さない値（ロックの回数など）だけなら知らせない
      _ <- users.save(u0.copy(name = "更新 次郎", failedAttempts = 3))
      n1 <- pending(xa, app.id)
      _ = assertEquals(n1, 0)

      // 属性が変わったら積む. 送れなければ残り（間を空けて送り直す）、送れたら消える
      u1 <- users.find(u0.id).map(_.get)
      _ <- users.save(u1.copy(attributes = Json.obj(key -> "じろう".asJson)))
      n2 <- pending(xa, app.id)
      _ = assertEquals(n2, 1)
      r1 <- notifier.send(PendingUserUpdate(app.id, u0.id, 0, ""))
      _ = assert(r1.isInstanceOf[OutboxResult.Retry], r1)
      _ <- status.set(Status.NoContent)
      r2 <- notifier.send(PendingUserUpdate(app.id, u0.id, 0, ""))
      _ = assertEquals(r2, OutboxResult.Sent)

      forms <- got.get
      token = forms.last.getFirst("user_update_token").get
      jwks <- keys.publicJwks
      body = Jose.verify(token, jwks).toOption.get
      c = body.hcursor
      _ = assertEquals(c.get[String]("aud").toOption, Some(client.clientId))
      _ = assertEquals(c.get[String]("iss").toOption, Some(cfg.publicUrl))
      // sub はクライアントの subMode（username）
      _ = assertEquals(c.get[String]("sub").toOption, Some(s"upd-$tag"))
      _ = assert(c.downField("events").downField(UserUpdateNotifier.Event).succeeded, body)
      cl = c.downField("claims")
      _ = assertEquals(cl.get[String]("nickname").toOption, Some("じろう"))
      _ = assertEquals(cl.get[String]("name").toOption, Some("更新 次郎"))
      _ = assertEquals(cl.get[String]("email").toOption, Some(s"upd-$tag@example.com"))

      // 未確認のアドレスに変えても、渡すのは以前の確認済みのアドレス（確認済みの値は変わらないので知らせない）
      u2 <- users.find(u0.id).map(_.get)
      _ <- sql(xa, s"delete from user_update_outbox where app_id = '${app.id}'")
      _ <- users.save(u2.withEmail(Some(s"upd2-$tag@example.com"), verified = false))
      n3 <- pending(xa, app.id)
      _ = assertEquals(n3, 0)
      // 確認が済んだら知らせる
      u3 <- users.find(u0.id).map(_.get)
      _ <- users.save(u3.withEmail(Some(s"upd2-$tag@example.com"), verified = true))
      n4 <- pending(xa, app.id)
      _ = assertEquals(n4, 1)
      _ <- notifier.send(PendingUserUpdate(app.id, u0.id, 0, ""))
      forms2 <- got.get
      body2 = Jose.verify(forms2.last.getFirst("user_update_token").get, jwks).toOption.get
      _ = assertEquals(
        body2.hcursor.downField("claims").get[String]("email").toOption,
        Some(s"upd2-$tag@example.com")
      )

      // 使ったホスト名が分からない記録（ドメインを足す前の分）は、そのアプリでいちばん多いホスト名の issuer で送る
      other <- users.create(sruru.db.NewUser(s"upd-o-$tag", None, "ほか")).map(_.toOption.get)
      _ <- apps.touchUsage(other.id, app.id, "members.example.com")
      u4 <- users.find(u0.id).map(_.get)
      _ <- users.save(u4.copy(attributes = Json.obj(key -> "さぶろう".asJson)))
      seen <- Ref.of[IO, List[PendingUserUpdate]](Nil)
      _ <- store.process(100)(p => seen.update(_ :+ p).as(OutboxResult.Sent))
      ps <- seen.get
      _ = assertEquals(ps.find(p => p.appId == app.id && p.userId == u0.id).map(_.domain), Some("members.example.com"))

      _ <- apps.delete(app.id)
      _ <- users.delete(other.id)
      _ <- users.delete(u0.id)
    } yield ()
  }

  private def pending(xa: doobie.Transactor[IO], appId: UUID): IO[Int] = {
    import doobie.implicits.*
    import doobie.postgres.implicits.*
    sql"select count(*) from user_update_outbox where app_id = $appId".query[Int].unique.transact(xa)
  }

  private def sql(xa: doobie.Transactor[IO], q: String): IO[Unit] = {
    import doobie.implicits.*
    doobie.Fragment.const(q).update.run.transact(xa).void
  }
}
