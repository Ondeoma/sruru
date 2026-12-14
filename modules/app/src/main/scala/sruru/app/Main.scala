package sruru.app

import sbirds.db.*
import sruru.core.ErrorCode

import sbirds.shared.AppError

import sbirds.http.{BodyLimit, Env, Errors, Health, RateLimit, SecurityHeaders, Spa}
import sbirds.net.NetGuard

import cats.effect.*
import cats.syntax.all.*
import com.comcast.ip4s.*
import doobie.implicits.*
import fs2.io.net.Network
import fs2.io.net.tls.TLSParameters
import org.http4s.*
import org.http4s.ember.client.EmberClientBuilder
import org.http4s.ember.server.EmberServerBuilder
import org.http4s.server.middleware.ErrorHandling
import sruru.api.*
import sruru.db.*
import sbirds.mail.{SmtpConfig, SmtpMailer}
import sbirds.observe.{HttpClientTelemetry, HttpTelemetry, Metrics, RumRoutes, Telemetry}

import scala.concurrent.duration.*

final case class TlsConfig(keystore: String, password: String, port: Int)

final case class AppConfig(port: Int,
                           bindHost: com.comcast.ip4s.Host,
                           db: DbConfig,
                           api: ApiConfig,
                           staticDir: Option[String],
                           smtp: Option[SmtpConfig],
                           appSecret: String,
                           appSecretPrevious: List[String],
                           tls: Option[TlsConfig])

object Main extends IOApp.Simple {

  // ログにトレースの ID・操作したユーザーを載せるため、IOLocal の文脈を Java のライブラリから見えるようにする
  // （IORuntime を作る前に設定する必要がある. オブジェクトの初期化は main より先に動く）
  Telemetry.prepare()

  private val version =
    Option(getClass.getPackage.getImplementationVersion).orElse(sys.env.get("APP_VERSION")).getOrElse("dev")

  private given org.typelevel.log4cats.LoggerFactory[IO] = org.typelevel.log4cats.slf4j.Slf4jFactory.create[IO]

  /** バックエンドのパス（画面の index.html を返さない）. */
  private val backendPrefixes = List(
    "api",
    "auth",
    "oauth2",
    "oauth",
    "saml",
    "scim",
    "mcp",
    ".well-known",
    "avatars",
    "app-icons",
    "brand-logos",
    "healthz"
  )

  /** ログインの入口（人がブラウザから送るもの）. IP ごとの回数の制限で数える. */
  private def loginEntry(req: Request[IO]): Boolean = {
    val path = req.pathInfo.renderString
    req.method == Method.POST && (path.startsWith("/api/login/") || path == "/api/setup")
  }

  private val tracedPrefixes = List("/api", "/auth", "/oauth2", "/oauth", "/saml", "/scim", "/mcp", "/.well-known")

  def run: IO[Unit] =
    for {
      cfg <- Config.load
      n <- Database.migrateWithRetry(cfg.db, notReady = ErrorCode.DatabaseNotReady)
      _ <- sbirds.observe.Log.println(s"[sruru] database migrated ($n migration(s) applied); node ${cfg.api.nodeId}")
      _ <- (for {
        _ <- Telemetry.resource("sruru", version, runtime)
        xa <- Database.transactor(cfg.db)
        _ <- gauges(xa)
        // 大きなヘッダーを返すサイトもある. 外への呼び出し（外部の IdP・バックチャネルログアウト・プッシュ）もトレースに出す（traceparent を付けて送る）
        http <- EmberClientBuilder.default[IO].withTimeout(
          30.seconds
        ).withMaxResponseHeaderSize(64 * 1024).build.map(HttpClientTelemetry(_))
        // 管理者が登録した URL へつなぐ（サイトのアイコンの取得・バックチャネルログアウト・利用者の変更の知らせ）.
        // 社内のアプリも登録するので、社内のネットワーク（プライベートのアドレス）にはつなぐ. ループバック・リンクローカル（メタデータ）は断る
        // （開発用の http://localhost は DEV_MODE のときだけ）
        guardedHttp <- NetGuard.client(
          if (cfg.api.devMode) NetGuard.Policy.allowAll else NetGuard.Policy(NetGuard.Allow.Private),
          timeout = 30.seconds,
          maxResponseHeaderSize = Some(64 * 1024) // 大きなヘッダーを返すサイトもある
        ).map(HttpClientTelemetry(_))
        box = Secrets.box(cfg.appSecret, cfg.appSecretPrevious)
        users = new UserStore(xa)
        groups = new GroupStore(xa)
        sessions = new SessionStore(xa)
        factors = new FactorStore(xa)
        apps = new AppStore(xa)
        // ポータル・ログイン・認可は、この要求のドメインの上書きを反映したアプリケーションを読む
        siteApps = apps.atSite(Site.current.map(_.map(_.id)))
        tokens = new TokenStore(xa)
        devices = new DeviceStore(xa)
        auditStore = new AuditStore(xa)
        settings = new SettingsStore(xa)
        fedStore = new FederationStore(xa)
        mails = new MailStore(xa)
        lock = new JobLock(xa, cfg.api.nodeId)
        policies <- Resource.eval(PolicyService.create(settings))
        domains <- Resource.eval(Domains.create(new DomainStore(xa), policies, cfg.api))
        keys <- Resource.eval(KeyService.create(tokens, box, "sruru"))
        _ <- Resource.eval(keys.ensure)
        pushStore = new sbirds.push.PushStore(xa, Some(box))
        push <- Resource.eval(sbirds.push.PushService.create(pushStore, http, cfg.api.publicUrl, "sruru"))
        audit = new AuditService(auditStore, Some(push))
        mail = new MailService(mails, cfg.smtp.map(new SmtpMailer(_)), cfg.api)
        notifier = new LogoutNotifier(apps, tokens, keys, guardedHttp, cfg.api)
        dir = new Directory(users, groups, factors, sessions, tokens, policies, notifier, cfg.api)
        auth = new SessionAuth(sessions, factors, dir, policies, cfg.api)
        login =
          new LoginService(dir, sessions, factors, tokens, siteApps, policies, audit, mail, box, cfg.api)
        fed = new FederationService(fedStore, dir, audit, box, http, lock, cfg.api)
        magic = new MagicLinkService(dir, login, sessions, factors, tokens, siteApps, audit, mail, cfg.api)
        gate = new AuthGate(auth, siteApps, dir, policies, audit)
        claims = new Claims(dir, siteApps)
        // 利用者の情報が変わったことを、使っているアプリへ知らせる（送り直しは DB の送信待ちから）
        updates =
          new UserUpdateNotifier(
            new UserUpdateStore(xa),
            users,
            siteApps,
            dir,
            claims,
            domains,
            keys,
            guardedHttp,
            cfg.api
          )
        oidc = new OidcRoutes(siteApps, tokens, devices, sessions, dir, keys, claims, gate, auth, audit, http, cfg.api)
        sso = new SsoRoutes(siteApps, new SsoAccounts(siteApps, sessions, dir), policies, auth)
        device = new DeviceRoutes(siteApps, devices, tokens, factors, gate, auth, audit, cfg.api)
        saml = new SamlRoutes(siteApps, tokens, sessions, dir, keys, gate, auth, audit, cfg.api)
        loginR = new LoginRoutes(
          login,
          magic,
          fed,
          fedStore,
          auth,
          sessions,
          tokens,
          siteApps,
          dir,
          factors,
          settings,
          policies,
          audit,
          box,
          cfg.api
        )
        me =
          new MeRoutes(
            dir,
            factors,
            sessions,
            tokens,
            siteApps,
            login,
            audit,
            box,
            settings,
            auth,
            cfg.api
          )
        adminR = new AdminRoutes(
          dir,
          factors,
          sessions,
          tokens,
          apps,
          fedStore,
          fed,
          auditStore,
          keys,
          me,
          login,
          claims,
          policies,
          audit,
          box,
          settings,
          new SiteIcon(guardedHttp),
          domains,
          new UserUpdateStore(xa),
          auth,
          cfg.api
        )
        domainR = new DomainRoutes(domains, dir, sessions, fedStore, audit, auth, cfg.api)
        scim = new ScimRoutes(dir, policies, audit, auth, cfg.api)
        oauthStore = new OAuthStore(xa)
        oauth = new OAuthRoutes(oauthStore, dir, auth, audit, cfg.api)
        resume = new ResumeRoutes(
          tokens,
          Map("oidc" -> oidc.resume, "saml" -> saml.resume, DeviceRoutes.Protocol -> device.resume),
          gate
        )
        _ <- Resource.eval(setupNotice(loginR))
        loops = List[IO[Unit]](
          // 前の形式・前の鍵で保存した秘密の値を、今の鍵に書き直す（起動のときに 1 回）
          Secrets.rewrap(xa, lock, box, settings),
          mail.loop,
          updates.loop,
          fed.loop,
          purgeLoop(sessions, dir, tokens, devices, factors, auditStore, mails, settings, policies, domains, lock),
          Loops.every(
            10.minutes,
            1.hour,
            ErrorCode.DynamicGroupsRecomputeFailed
          )(lock.exclusive("dynamic-groups", 50.minutes)(dir.recomputeAll))
        )
        _ <- loops.traverse_(_.background)
        rest = health(xa, cfg.api.nodeId) <+> loginR.routes <+>
          new MagicLinkRoutes(magic, dir, siteApps, auth, cfg.api).routes <+>
          new DirectoryRoutes(users, groups, apps, auth, cfg.api).routes <+>
          new AppLeaveRoutes(dir, apps, tokens, oauthStore, audit, auth, cfg.api).routes <+> me.routes <+>
          adminR.routes <+>
          domainR.routes <+>
          oidc.routes <+> sso.routes <+> device.routes <+>
          oauth.routes <+> saml.routes <+>
          resume.routes <+> scim.routes <+> RumRoutes.routes <+> new PushRoutes(pushStore, push, auth).routes
        app = rest <+> new McpRoutes(rest, auth, cfg.api).routes
        // IP ごとの回数の制限（ログインの入口だけ. 1分あたり RATE_LIMIT_AUTH 回. 既定 60. 0 なら制限しない）.
        // 送ってきた人の IP は、ほかと同じくポリシー（信じるプロキシ・利用者のアドレスのヘッダー）で決める.
        // トークン・SCIM・他サイトからのリダイレクトで来る入口は、同じ IP からまとめて来るので数えない.
        loginLimit = RateLimit.counter(Env.int("RATE_LIMIT_AUTH").getOrElse(60)).toList
        limited = RateLimit.keyed(app, ErrorCode.TooManyRequests)(req =>
          auth.reqCtx(req).map(c => Option(c.ip).filter(_ != "-").map(RateLimit.keyOf))
        )(req => if (loginEntry(req)) loginLimit else Nil)
        all = cfg.staticDir.fold(limited)(d =>
          limited <+> Spa.routes(d, Spa.firstSegment(backendPrefixes*), appNames = loginR.appNames)
        )
        // 本文は 2MB まで（画像は 512KB まで. それより大きな要求で資源を使い切らないように）
        // 要求ごとに、アクセスしたホスト名からドメインを決める（ポリシー・公開 URL・セッションがそれに従う）
        httpApp <- HttpTelemetry(
          securityHeaders(cfg.api.cookieSecure)(
            domains.middleware(ErrorHandling.Custom.recoverWith(BodyLimit(
              2L * 1024 * 1024,
              ErrorCode.RequestTooLarge
            )(all).orNotFound)(handler))
          ),
          tracedPrefixes
        )
        _ <- EmberServerBuilder.default[IO]
          .withHost(cfg.bindHost)
          .withPort(Port.fromInt(cfg.port).getOrElse(port"8080"))
          .withShutdownTimeout(5.seconds)
          .withHttpApp(httpApp)
          .build
        _ <- cfg.tls.traverse_ { t =>
          // クライアント証明書を求める（提示しなくても接続はできる. 証明書でのログインのときだけ使う）
          Resource.eval(Network[IO].tlsContext.fromKeyStoreFile(
            fs2.io.file.Path(t.keystore),
            t.password.toCharArray,
            t.password.toCharArray
          ))
            .flatMap(ctx =>
              EmberServerBuilder.default[IO].withHost(cfg.bindHost).withPort(Port.fromInt(t.port).getOrElse(port"8443"))
                .withTLS(
                  ctx,
                  TLSParameters(wantClientAuth = true)
                ).withShutdownTimeout(5.seconds).withHttpApp(httpApp).build
            )
            .evalTap(_ => sbirds.observe.Log.println(s"[sruru] listening on :${t.port} (TLS, client certificates)"))
        }
        _ <- Resource.eval(sbirds.observe.Log.println(s"[sruru] listening on :${cfg.port} (${cfg.api.publicUrl})"))
      } yield ()).useForever
    } yield ()

  /** DB から定期的に読むメトリクス（skorimako のダッシュボード・アラート用）. */
  private def gauges(xa: doobie.Transactor[IO]): Resource[IO, Unit] = {
    def q(sqlText: doobie.Fragment): IO[Long] = sqlText.query[Long].unique.transact(xa)
    List(
      Metrics.gauge(
        "sruru.users.active",
        "有効なユーザーの数（サービスアカウントを除く）"
      )(q(sql"select count(*) from users where not disabled and not is_service")),
      Metrics.gauge("sruru.users.locked", "ロック中のユーザーの数")(q(sql"select count(*) from users where locked_until > now()")),
      Metrics.gauge(
        "sruru.users.active_24h",
        "24時間以内にログインしたユーザーの数"
      )(q(sql"select count(*) from users where last_login_at > now() - interval '24 hours'")),
      Metrics.gauge("sruru.apps.enabled", "有効なアプリケーションの数")(q(sql"select count(*) from applications where enabled")),
      Metrics.gauge(
        "sruru.sessions.active",
        "有効なログイン（セッション）の数"
      )(q(sql"select count(*) from logins where expires_at > now()")),
      Metrics.gauge(
        "sruru.mail.outbox",
        "送信待ちのメールの数"
      )(q(sql"select count(*) from mail_outbox where sent_at is null and attempts < 10"))
    ).sequence_
  }

  private def setupNotice(login: LoginRoutes): IO[Unit] =
    // セットアップのトークンは秘密の値なので、ロガー（OTLP で skorimako に送られる）を通さず標準出力にだけ出す
    login.setupToken.flatMap(_.traverse_(t =>
      IO.println(s"[sruru] 管理者がいません。画面の /setup で最初の管理者を作ってください。セットアップのトークン: $t")
    ))

  /** ロードバランサー用のヘルスチェック. DB（プライマリ）に書けない状態なら 503（例外の内容は応答に出さず、ログにだけ残す）. */
  private def health(xa: doobie.Transactor[IO], node: String): HttpRoutes[IO] =
    Health.routes(
      Database.isPrimary(xa),
      s"ok $node",
      e => sbirds.observe.Log.report(ErrorCode.HealthCheckFailed, e.getMessage, e)
    )

  private val handler: PartialFunction[Throwable, IO[Response[IO]]] = {
    case e: AppError => Errors.respond(e)
    case e: OAuthFailure => IO.pure(OAuthEndpoint.response(e.error))
    // 読めない本文（フォーム・JSON）: パーサーの文言は返さない（ログには cause として出る）
    case e: MessageFailure => Errors.respond(AppError(ErrorCode.RequestBodyUnreadable, None, Some(e)))
    case e => Errors.respond(AppError(ErrorCode.Unexpected, None, Some(e)))
  }

  /** RUM の読み込み先（CSP の script-src・connect-src に足す. 未設定なら足さない）. */
  private lazy val rumOrigin: Option[String] = RumRoutes.origin

  /**
   * 画面（HTML で、応答が自分で CSP を付けていないもの）の CSP.
   * 画面のブラウザの観測（skorimako の RUM）はログインした後の画面だけで読む. ログイン・同意・パスワードの再設定などの画面では
   * 外部のスクリプトを許さない（画面の Observe もその画面で開いたページでは読み込まない）.
   */
  private def pageCsp(req: Request[IO]): String = {
    val rum = rumOrigin.filterNot(_ => sruru.shared.Pages.isPublic(req.pathInfo.renderString)).fold("")(" " + _)
    s"default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self'$rum; connect-src 'self'$rum; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https: http:"
  }

  /**
   * すべての応答に付けるヘッダー（埋め込み・MIME の推測の禁止・CSP. 応答が自分で付けたものはそのまま）.
   * 公開の URL が https なら、以後 http で接続させない（Cookie の盗み見・SSL ストリップを防ぐ）.
   */
  private def securityHeaders(https: Boolean)(app: HttpApp[IO]): HttpApp[IO] =
    SecurityHeaders.appWith(req =>
      SecurityHeaders.Policy(
        hsts = SecurityHeaders.hsts(https, "max-age=31536000; includeSubDomains"),
        csp = Some(pageCsp(req)),
        // マジックリンク・再設定などトークンを URL に載せて開く画面は、Referer を送らない（画面は開いてすぐ URL から消す）
        referrer = Some(
          if sruru.shared.Pages.hasSecretInUrl(req.pathInfo.renderString) then "no-referrer"
          else "strict-origin-when-cross-origin"
        )
      )
    )(app)

  /** 期限切れのセッション・トークン・監査ログの掃除（1時間ごと. 1ノードだけ）. */
  private def purgeLoop(sessions: SessionStore,
                        dir: Directory,
                        tokens: TokenStore,
                        devices: DeviceStore,
                        factors: FactorStore,
                        audit: AuditStore,
                        mails: MailStore,
                        settings: SettingsStore,
                        policies: PolicyService,
                        domains: Domains,
                        lock: JobLock): IO[Unit] =
    Loops.every(2.minutes, 1.hour, ErrorCode.PurgeFailed)(lock.exclusive("purge", 50.minutes) {
      for {
        now <- IO.realTimeInstant
        p <- policies.global
        ds <- domains.store.all
        // 消したログインは、トークンの失効とバックチャネルの通知まで行う（自動で終わったログインのトークンを残さない）
        ended <- sessions.purgeLogins(now)
        _ <- ended.traverse_((lid, uid) => dir.endLogin(uid, lid))
        // 無操作の時間は、ログインしたドメインとユーザーごと（ドメイン・グループの上書き）.
        // 全体・ドメイン・グループのうち最も短い時間を過ぎたものを候補にして、ドメインとユーザーごとに判定する
        gs <- dir.groups.all
        idles =
          (p.session.idleMinutes :: ds.flatMap(_.policy.session.idleMinutes) :::
            gs.flatMap(_.policy.flatMap(_.session.idleMinutes))).filter(_ > 0)
        cand <-
          idles.minOption.fold(IO.pure(List.empty[(java.util.UUID, java.util.UUID, java.time.Instant, String)]))(mi =>
            sessions.idleLogins(now.minusSeconds(mi.toLong * 60))
          )
        _ <- cand.groupBy(l => (l._2, l._4)).toList.traverse_ {
          case ((uid, host), ls) =>
            // 消されたドメインのログインは、ドメインを消すときに終わらせている（残っていても、既定のポリシーで判定する）
            dir.users.find(uid).flatMap(_.traverse_(u =>
              Site.within(ds.find(_.host == host))(dir.policyFor(u)).flatMap { up =>
                ls.filter(l =>
                  up.session.idleMinutes > 0 && l._3.plusSeconds(up.session.idleMinutes.toLong * 60).isBefore(now)
                )
                  .traverse_(l => sessions.deleteLogin(l._1).flatMap(_.traverse_(_ => dir.endLogin(uid, l._1))))
              }
            ))
        }
        _ <- sessions.purgeExpired(now)
        _ <- tokens.purge(now)
        _ <- devices.purge(now)
        _ <- factors.purgeThrottle(now.minusSeconds(86400))
        _ <- factors.purgeEmailTokens(now)
        _ <- mails.purge(now.minusSeconds(30L * 86400))
        // 全体・ドメイン・グループのどこからも使われていないロゴ（上げてから1日たったもの）
        logos =
          (p.branding.logo.toList ++ ds.flatMap(_.policy.branding.logo) ++
            gs.flatMap(_.policy.flatMap(_.branding.logo))).flatMap(l =>
            scala.util.Try(java.util.UUID.fromString(l)).toOption
          )
        _ <- settings.purgeLogos(logos.toSet, now.minusSeconds(86400))
        _ <-
          IO.whenA(p.audit.retentionDays > 0)(audit.purge(now.minusSeconds(p.audit.retentionDays.toLong * 86400)).void)
      } yield ()
    })
}
