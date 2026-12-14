package sruru.api

import sbirds.db.*
import sbirds.mail.{Mail, Mailer}
import sbirds.shared.Csv
import cats.effect.*
import cats.syntax.all.*
import doobie.implicits.*
import io.circe.Json
import munit.CatsEffectSuite
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.http4s.client.Client
import org.http4s.headers.{Authorization, Cookie}
import org.http4s.implicits.*
import sruru.core.*
import sruru.db.*
import sruru.security.*
import sruru.shared.*

import java.util.UUID

/** CSV の行の読み取り（DB は使わない）. */
class UserImportParseSpec extends munit.FunSuite {

  private def attr(key: String, label: String, kind: String) =
    AttributeDef(key, label, kind, "", false, false, None, 0)
  private val defs = List(attr("nickname", "ニックネーム", "string"), attr("level", "レベル", "number"))

  test("日本語の見出し・属性（キーと表示名）・グループの区切り・BOM・\"...\" の中の改行を読む") {
    val csv = "﻿ユーザー名,名前,メールアドレス,グループ,ニックネーム,attr:level\r\n" +
      "taro, 山田 太郎 ,taro@example.com,営業;全社員,たろう,3\r\n" +
      "\r\n" +
      "\"hana\",\"佐藤\n花子\",,全社員,,\r\n" +
      "jiro,次郎,,,,x\r\n"
    val rows = UserImport.parse(csv, defs).toOption.get
    assertEquals(rows.map(_.line), List(2, 4, 6))
    val r1 = rows.head
    assertEquals((r1.req.username, r1.req.name, r1.req.email), ("taro", "山田 太郎", Some("taro@example.com")))
    assertEquals(r1.groups, List("営業", "全社員"))
    assertEquals(
      r1.req.attributes,
      Json.obj("nickname" -> Json.fromString("たろう"), "level" -> Json.fromDoubleOrNull(3))
    )
    assertEquals(rows(1).req.name, "佐藤\n花子")
    assertEquals(rows(1).req.email, None)
    assertEquals(rows(1).error, None)
    // 数の属性に数でない値を書いた行は、その行だけ誤り
    assert(rows(2).error.exists(_.contains("レベル")), rows(2).error)
  }

  test("書き出すセルは、式として動く値（先頭の空白・タブ・改行の後も）に ' を付ける") {
    assertEquals(Csv.quoted("=1+1"), "\"'=1+1\"")
    assertEquals(Csv.quoted("\t=cmd"), "\"'\t=cmd\"")
    assertEquals(Csv.quoted(" @x"), "\"' @x\"")
    assertEquals(Csv.quoted("a\"b"), "\"a\"\"b\"")
    assertEquals(Csv.quoted("山田"), "\"山田\"")
  }

  test("見出しの誤り（分からない列・ユーザー名の列がない・同じ列が2つ・行がない）は全体を誤りにする") {
    assert(UserImport.parse("username,mail_addr\nx,y", defs).left.exists(_.contains("mail_addr")))
    assert(UserImport.parse("name,email\nx,y", defs).left.exists(_.contains("ユーザー名")))
    assert(UserImport.parse("username,ユーザー名\nx,y", defs).isLeft)
    assert(UserImport.parse("username\n", defs).isLeft)
    assert(UserImport.parse("", defs).isLeft)
  }
}

/**
 * ユーザーの一括登録と、ログインの案内のメール（ログインの URL・ユーザー名・パスワード）.
 * DB を使う（TEST_DATABASE_URL がなければ飛ばす）.
 */
class UserImportSpec extends CatsEffectSuite {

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

  /** Main と同じ組み立て（外部への HTTP は使わない. メールは送信待ちの表に入るだけ）. */
  private final class Env(val xa: doobie.Transactor[IO]) {
    private val http = Client.fromHttpApp[IO](HttpApp.notFound)
    private val box = Secrets.box("sruru-test-secret-0123456789abcdef", Nil)
    val users = new UserStore(xa)
    val groups = new GroupStore(xa)
    private val sessions = new SessionStore(xa)
    private val factors = new FactorStore(xa)
    private val apps = new AppStore(xa)
    private val tokens = new TokenStore(xa)
    private val settings = new SettingsStore(xa)
    private val fedStore = new FederationStore(xa)
    private val mailer = new Mailer { def send(m: Mail): IO[Unit] = IO.unit }

    def app: IO[HttpApp[IO]] =
      for {
        policies <- PolicyService.create(settings)
        keys <- KeyService.create(tokens, box, "sruru")
        domains <- Domains.create(new DomainStore(xa), policies, cfg)
      } yield {
        val audit = new AuditService(new AuditStore(xa))
        val mail = new MailService(new MailStore(xa), Some(mailer), cfg)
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
        val login = new LoginService(dir, sessions, factors, tokens, apps, policies, audit, mail, box, cfg)
        val me =
          new MeRoutes(
            dir,
            factors,
            sessions,
            tokens,
            apps,
            login,
            audit,
            box,
            settings,
            auth,
            cfg
          )
        new AdminRoutes(
          dir,
          factors,
          sessions,
          tokens,
          apps,
          fedStore,
          new FederationService(fedStore, dir, audit, box, http, new JobLock(xa, "test"), cfg),
          new AuditStore(xa),
          keys,
          me,
          login,
          new Claims(dir, apps),
          policies,
          audit,
          box,
          settings,
          new SiteIcon(http),
          domains,
          auth,
          cfg
        ).routes.orNotFound
      }

    def tag: String = UUID.randomUUID().toString.take(8)

    /** ログインした管理者のブラウザの Cookie. */
    def admin: IO[RequestCookie] =
      for {
        u <- users.create(NewUser("imp-admin-" + tag, None, "管理 太郎", isAdmin = true)).map(_.toOption.get)
        now <- IO.realTimeInstant
        t = Crypto.randomToken()
        bs <- sessions.createBrowser(Crypto.sha256(t), "127.0.0.1", None, now.plusSeconds(3600))
        _ <- sessions.upsertLogin(bs.id, u.id, List("pwd"), "127.0.0.1", None, now.plusSeconds(3600))
      } yield RequestCookie(cfg.cookieName, t)

    /** 管理者の API トークン（admin スコープ）. */
    def adminToken: IO[String] =
      users.create(NewUser("imp-token-" + tag, None, "管理 次郎", isAdmin = true)).map(_.toOption.get).flatMap { u =>
        val (t, prefix) = ApiTokens.generate()
        factors.createToken(u.id, "テスト", prefix, Crypto.sha256(t), List(TokenScopes.Admin, TokenScopes.Write), None)
          .as(t)
      }

    /** この宛先の送信待ちのメールの、件名と文字の本文. */
    def mailsTo(to: String): IO[List[(String, String)]] =
      sql"select subject, body from mail_outbox where to_addr = $to order by id".query[(String, String)].to[List]
        .transact(xa)
  }

  private def withDb(name: String)(body: Env => IO[Unit]): Unit =
    test(name)(if dbCfg.isEmpty then IO(assume(false, "TEST_DATABASE_URL が未設定")) else body(Env(xaFixture())))

  private def post[A: io.circe.Encoder](app: HttpApp[IO], ck: RequestCookie, path: String, body: A): IO[Response[IO]] =
    app.run(
      Request[IO](Method.POST, Uri.unsafeFromString(path)).withEntity(body).putHeaders(Cookie(ck), "X-Sruru" -> "1")
    )

  private def importCsv(app: HttpApp[IO], ck: RequestCookie, r: UserImportReq): IO[UserImportDto] =
    post(app, ck, "/api/admin/users/import", r).flatMap { res =>
      assertEquals(res.status, Status.Ok)
      res.as[UserImportDto]
    }

  withDb("確かめ（dryRun）は誤りを行ごとに返し、誰も登録しない") { env =>
    val t = env.tag
    for {
      app <- env.app
      ck <- env.admin
      _ <- env.users.create(NewUser(s"exists-$t", None, "既存"))
      csv = List(
        "username,name,email,groups",
        s"ok-$t,正常,ok-$t@example.com,",
        s"dup-$t,重複1,,",
        s"dup-$t,重複2,,",
        s"nogroup-$t,グループなし,ng-$t@example.com,存在しないグループ-$t",
        s"exists-$t,既存,ex-$t@example.com,",
        s"nomail-$t,メールなし,,",
        "bad name!,不正,,"
      ).mkString("\n")
      r <- importCsv(app, ck, UserImportReq(csv, dryRun = true, sendInvite = true))
      errs = r.rows.map(x => x.username -> x.error)
      _ = assert(!r.done)
      _ = assertEquals(errs.head, s"ok-$t" -> "")
      _ = assert(errs.filter(_._1 == s"dup-$t").forall(_._2.contains("ほかにも")), errs)
      _ = assert(errs.find(_._1 == s"nogroup-$t").exists(_._2.contains("グループ")), errs)
      _ = assert(errs.find(_._1 == s"exists-$t").exists(_._2.contains("使われています")), errs)
      _ = assert(errs.find(_._1 == s"nomail-$t").exists(_._2.contains("メールアドレス")), errs)
      _ = assert(errs.last._2.nonEmpty, errs)
      created <- env.users.byUsername(s"ok-$t")
      _ = assertEquals(created, None)
    } yield ()
  }

  withDb("登録すると、グループに入れ、案内のメールにログインの URL・ユーザー名・パスワードを書く（パスワードは返さない）") { env =>
    val t = env.tag
    for {
      app <- env.app
      ck <- env.admin
      g <- env.groups.create(NewGroup(s"営業-$t")).map(_.toOption.get)
      csv = s"ユーザー名,名前,メールアドレス,グループ,パスワード\n" +
        s"a-$t,招待 一郎,a-$t@example.com,営業-$t,\n" +
        s"b-$t,招待 二郎,b-$t@example.com,,Given-Passw0rd-$t\n" +
        s"bad name!,誤り,,,\n"
      r <- importCsv(app, ck, UserImportReq(csv, dryRun = false, sendInvite = true))
      _ = assert(r.done)
      _ = assertEquals(r.rows.count(_.userId.isDefined), 2)
      _ = assert(r.rows.forall(_.password.isEmpty), r.rows)
      a <- env.users.byUsername(s"a-$t").map(_.get)
      _ = assert(a.mustChangePassword && a.emailVerified)
      members <- env.groups.members(g.id)
      _ = assertEquals(members, List(a.id))
      ma <- env.mailsTo(s"a-$t@example.com")
      _ = assertEquals(ma.size, 1)
      (subject, body) = ma.head
      _ = assert(subject.contains("ログインのご案内"), subject)
      _ = assert(body.contains(s"a-$t") && body.contains("http://localhost:9100/login"), body)
      // メールに書いたパスワードでログインできる（生成したパスワードは本文のコードの行）
      pw = body.linesIterator.map(_.trim).find(l => a.passwordHash.exists(h => Passwords.verify(l, h)))
      _ = assert(pw.isDefined, body)
      mb <- env.mailsTo(s"b-$t@example.com")
      _ = assert(mb.head._2.contains(s"Given-Passw0rd-$t"), mb)
    } yield ()
  }

  withDb("案内を送らなければ、生成したパスワードを一度だけ返す") { env =>
    val t = env.tag
    for {
      app <- env.app
      ck <- env.admin
      r <- importCsv(app, ck, UserImportReq(s"username,email\nc-$t,c-$t@example.com", dryRun = false))
      c <- env.users.byUsername(s"c-$t").map(_.get)
      pw = r.rows.head.password.get
      _ = assert(c.passwordHash.exists(Passwords.verify(pw, _)))
      mails <- env.mailsTo(s"c-$t@example.com")
      _ = assertEquals(mails, Nil)
    } yield ()
  }

  withDb("パスワードの設定で案内を送る. 登録のないホスト名・メールアドレスのない利用者は 400") { env =>
    val t = env.tag
    for {
      app <- env.app
      ck <- env.admin
      u <- env.users.create(NewUser(s"d-$t", Some(s"d-$t@example.com"), "招待 四郎", emailVerified = true))
        .map(_.toOption.get)
      r <- post(app, ck, s"/api/admin/users/${u.id}/password", SetPasswordReq(sendInvite = true))
      _ = assertEquals(r.status, Status.Ok)
      g <- r.as[GeneratedPasswordDto]
      _ = assertEquals(g.password, None)
      mails <- env.mailsTo(s"d-$t@example.com")
      _ = assertEquals(mails.size, 1)
      bad <- post(
        app,
        ck,
        s"/api/admin/users/${u.id}/password",
        SetPasswordReq(sendInvite = true, domain = "nowhere.invalid")
      )
      _ = assertEquals(bad.status, Status.BadRequest)
      n <- env.users.create(NewUser(s"e-$t", None, "メールなし")).map(_.toOption.get)
      noMail <- post(app, ck, s"/api/admin/users/${n.id}/password", SetPasswordReq(sendInvite = true))
      _ = assertEquals(noMail.status, Status.BadRequest)
    } yield ()
  }

  private def byToken[A: io.circe.Encoder](app: HttpApp[IO], t: String, m: Method, path: String, body: A) =
    app.run(
      Request[IO](m, Uri.unsafeFromString(path)).withEntity(body)
        .putHeaders(Authorization(Credentials.Token(AuthScheme.Bearer, t)))
    )

  withDb("admin のトークンでは、管理者を作れず、管理者にもできない（管理者を増やすのは画面からだけ）") { env =>
    val t = env.tag
    for {
      app <- env.app
      token <- env.adminToken
      made <- byToken(app, token, Method.POST, "/api/admin/users", UserReq(s"tok-admin-$t", "昇格", isAdmin = true))
      _ = assertEquals(made.status, Status.Forbidden)
      none <- env.users.byUsername(s"tok-admin-$t")
      _ = assertEquals(none, None)
      plain <- byToken(app, token, Method.POST, "/api/admin/users", UserReq(s"tok-user-$t", "一般"))
      _ = assertEquals(plain.status, Status.Ok)
      u <- plain.as[UserDto]
      up <- byToken(app, token, Method.PUT, s"/api/admin/users/${u.id}", UserReq(s"tok-user-$t", "一般", isAdmin = true))
      _ = assertEquals(up.status, Status.Forbidden)
      // 管理者のグループに入れる形でも通さない
      g <- env.groups.create(NewGroup(s"管理-$t", isAdmin = true)).map(_.toOption.get)
      viaGroup <- byToken(
        app,
        token,
        Method.PUT,
        s"/api/admin/users/${u.id}",
        UserReq(s"tok-user-$t", "一般", groupIds = Some(List(g.id)))
      )
      _ = assertEquals(viaGroup.status, Status.Forbidden)
      after <- env.users.byUsername(s"tok-user-$t").map(_.get)
      _ = assert(!after.isAdmin)
      // 画面（Cookie）からは管理者にできる
      ck <- env.admin
      web <- app.run(
        Request[IO](Method.PUT, Uri.unsafeFromString(s"/api/admin/users/${u.id}"))
          .withEntity(UserReq(s"tok-user-$t", "一般", isAdmin = true)).putHeaders(Cookie(ck), "X-Sruru" -> "1")
      )
      _ = assertEquals(web.status, Status.Ok)
    } yield ()
  }

  withDb("ほかの人のメールアドレスは、ユーザー名にできない（作成・変更とも. 自分のアドレスは使える）") { env =>
    val t = env.tag
    val victim = s"victim-$t@example.com"
    for {
      _ <- env.users.create(NewUser(s"v-$t", Some(victim), "本人", emailVerified = true))
      taken <- env.users.create(NewUser(victim, None, "なりすまし"))
      _ = assert(taken.isLeft, taken)
      other <- env.users.create(NewUser(s"o-$t", None, "別の人")).map(_.toOption.get)
      renamed <- env.users.save(other.copy(username = victim.toUpperCase))
      _ = assert(renamed.isLeft, renamed)
      // ユーザー名を変えない保存は、これまでどおり通る
      same <- env.users.save(other.copy(name = "別の人 2"))
      _ = assert(same.isRight, same)
      // 自分のアドレスをユーザー名にするのはよい
      own <- env.users.create(NewUser(s"own-$t@example.com", Some(s"own-$t@example.com"), "自分"))
      _ = assert(own.isRight, own)
    } yield ()
  }
}
