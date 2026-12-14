package sruru.api

import sbirds.db.*
import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.client.Client
import sruru.core.*
import sruru.db.*
import sruru.security.*

import java.time.Instant
import java.util.UUID

/**
 * 利用者の情報が変わったら、使っているアプリへ署名した JWT で知らせる（UserUpdateNotifier）.
 * DB を使う（TEST_DATABASE_URL がなければ飛ばす）.
 */
class UserUpdateSpec extends DbSuite {

  private val cfg = ApiConfig(publicUrl = "http://localhost:9100", cookieSecure = false)

  /** 受け取った本文を控え、status を返す（送り先のアプリの代わり）. */
  private def receiver(got: Ref[IO, List[UrlForm]], status: Ref[IO, Status]): Client[IO] =
    Client.fromHttpApp(HttpApp[IO](req =>
      req.as[UrlForm].flatMap(f => got.update(_ :+ f)) *> status.get.map(Response[IO](_))
    ))

  /** 知らせを送る側の組み立て（送り先は http）. */
  private final class Rig(xa: doobie.Transactor[IO], http: Client[IO]) {
    val users = new UserStore(xa)
    val apps = new AppStore(xa)
    val store = new UserUpdateStore(xa)
    private val tokens = new TokenStore(xa)
    private val box = Secrets.box("sruru-test-secret-0123456789abcdef", Nil)
    val tag = UUID.randomUUID().toString.take(8)
    private val now = Instant.now()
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

    /** 知らせを送るもの（と、署名を確かめる鍵）. */
    def notifier: IO[(UserUpdateNotifier, KeyService)] =
      for {
        policies <- PolicyService.create(new SettingsStore(xa))
        keys <- KeyService.create(tokens, box, "sruru")
        _ <- keys.ensure
        domains <- Domains.create(new DomainStore(xa), policies, cfg)
        dir = new Directory(
          users,
          new GroupStore(xa),
          new FactorStore(xa),
          new SessionStore(xa),
          tokens,
          policies,
          new LogoutNotifier(apps, tokens, keys, http, cfg),
          cfg
        )
      } yield (new UserUpdateNotifier(store, users, apps, dir, new Claims(dir, apps), domains, keys, http, cfg), keys)
  }

  withDb("名前・属性・確認済みのアドレスが変わったら、使っているアプリへ知らせ、届かなければ送り直す") { xa =>
    for {
      got <- Ref.of[IO, List[UrlForm]](Nil)
      status <- Ref.of[IO, Status](Status.InternalServerError)
      rig = new Rig(xa, receiver(got, status))
      users = rig.users
      apps = rig.apps
      store = rig.store
      app = rig.app
      client = rig.client
      tag = rig.tag
      key = "nick_" + tag
      nk <- rig.notifier
      (notifier, keys) = nk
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

  test("続けて失敗したときに止める秒数: PauseAfter 回目で 1 分、以後は倍にして最大 1 時間") {
    val n = UserUpdateStore.PauseAfter
    assertEquals(UserUpdateStore.pauseSeconds(n - 1), 0)
    assertEquals((n to n + 7).toList.map(UserUpdateStore.pauseSeconds), List(60, 120, 240, 480, 960, 1920, 3600, 3600))
    assertEquals(UserUpdateStore.pauseSeconds(100), 3600)
  }

  withDb("続けて失敗したアプリへは一時的に送らず（回数も数えない）、すぐ再開でき、送れたら元に戻る") { xa =>
    import doobie.implicits.*
    import doobie.postgres.implicits.*
    def attempts(appId: UUID): IO[List[Int]] =
      sql"select attempts from user_update_outbox where app_id = $appId order by attempts desc".query[Int].to[List]
        .transact(xa)
    for {
      got <- Ref.of[IO, List[UrlForm]](Nil)
      status <- Ref.of[IO, Status](Status.ServiceUnavailable)
      rig = new Rig(xa, receiver(got, status))
      nk <- rig.notifier
      notifier = nk._1
      _ <- rig.apps.create(rig.app, Some(rig.client), None)
      us <- (1 to 8).toList.traverse(i =>
        rig.users.create(sruru.db.NewUser(s"brk-$i-${rig.tag}", None, s"止め $i")).map(_.toOption.get)
      )
      _ <- us.traverse_(u => rig.apps.touchUsage(u.id, rig.app.id, ""))
      _ <- UserUpdateStore.enqueueAppUsers(rig.app.id).transact(xa)
      pauses <- Ref.of[IO, List[NotifyHealth]](Nil)
      before <- IO.realTimeInstant
      _ <- rig.store.process(1000, (id, h) => pauses.update(_ :+ h).whenA(id == rig.app.id))(notifier.send)

      // 5 回続けて失敗したら止め、残りの 3 件は送らずに期限まで後ろへずらす（送り直しの回数は数えない）
      a1 <- attempts(rig.app.id)
      _ = assertEquals(a1, List.fill(UserUpdateStore.PauseAfter)(1) ++ List.fill(8 - UserUpdateStore.PauseAfter)(0))
      ps <- pauses.get
      _ = assertEquals(ps.map(_.failures), List(UserUpdateStore.PauseAfter))
      _ = assert(ps.head.pausedUntil.exists(t => t.isAfter(before.plusSeconds(50))), ps)
      h1 <- rig.store.health(rig.app.id)
      _ = assertEquals((h1.failures, h1.pending, h1.lastError), (UserUpdateStore.PauseAfter, 8, Some("HTTP 503")))
      paused <- rig.store.paused(rig.app.id)
      _ = assert(paused)

      // 止めている間は、送る時刻になっても送らない
      _ <- sql"update user_update_outbox set next_at = now() where app_id = ${rig.app.id}".update.run.transact(xa)
      _ <- rig.store.process(1000)(notifier.send)
      a2 <- attempts(rig.app.id)
      _ = assertEquals(a2, a1)

      // すぐ再開する: 止めるのをやめ、回数を戻してすぐ送る. 送れたら送信待ちは無くなり、失敗の数も 0
      _ <- rig.store.resume(rig.app.id)
      h2 <- rig.store.health(rig.app.id)
      _ = assertEquals((h2.failures, h2.pausedUntil), (0, None))
      _ <- status.set(Status.NoContent)
      _ <- rig.store.process(1000)(notifier.send)
      h3 <- rig.store.health(rig.app.id)
      _ = assertEquals((h3.failures, h3.pausedUntil, h3.pending), (0, None, 0))

      // 止める前に送れたら、続けての失敗は数え直す（4 回失敗 → 送れた → また 4 回失敗しても止めない）
      _ <- (1 to UserUpdateStore.PauseAfter - 1).toList.traverse_(_ => rig.store.failed(rig.app.id, "x"))
      _ <- rig.store.succeeded(rig.app.id)
      h4 <- (1 to UserUpdateStore.PauseAfter - 1).toList.traverse(_ => rig.store.failed(rig.app.id, "x")).map(_.last)
      _ = assertEquals((h4.failures, h4.pausedUntil), (UserUpdateStore.PauseAfter - 1, None))

      _ <- rig.apps.delete(rig.app.id)
      _ <- us.traverse_(u => rig.users.delete(u.id))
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
