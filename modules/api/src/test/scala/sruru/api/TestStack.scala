package sruru.api

import cats.effect.*
import doobie.Transactor
import org.http4s.*
import org.http4s.client.Client
import sbirds.db.JobLock
import sbirds.mail.Mailer
import sruru.db.*

/**
 * テストでの Main と同じ組み立て（外部への HTTP は使わない. メールは送信待ちの表に入るだけ）.
 * 表ごとの Store はここで作り、サービス（ポリシー・鍵・ドメインを読んでから作るもの）は services で作る.
 */
final class TestStack(val xa: Transactor[IO], val cfg: ApiConfig) {
  val http: Client[IO] = Client.fromHttpApp[IO](HttpApp.notFound)
  val box = Secrets.box("sruru-test-secret-0123456789abcdef", Nil)
  val users = new UserStore(xa)
  val groups = new GroupStore(xa)
  val sessions = new SessionStore(xa)
  val factors = new FactorStore(xa)
  val apps = new AppStore(xa)
  val tokens = new TokenStore(xa)
  val auditStore = new AuditStore(xa)
  val settings = new SettingsStore(xa)
  val fedStore = new FederationStore(xa)

  /** サービスを組み立てる（mailer がなければメールは送らない）. */
  def services(mailer: Option[Mailer] = None): IO[TestServices] =
    for {
      policies <- PolicyService.create(settings)
      keys <- KeyService.create(tokens, box, "sruru")
      domains <- Domains.create(new DomainStore(xa), policies, cfg)
    } yield new TestServices(this, policies, keys, domains, mailer)
}

/** 組み立てたサービスと Routes. */
final class TestServices(s: TestStack,
                         val policies: PolicyService,
                         val keys: KeyService,
                         val domains: Domains,
                         mailer: Option[Mailer]) {
  import s.*

  val audit = new AuditService(auditStore)
  val mail = new MailService(new MailStore(xa), mailer, cfg)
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
  val claims = new Claims(dir, apps)
  val me = new MeRoutes(dir, factors, sessions, tokens, apps, login, audit, box, settings, auth, cfg)

  def admin: AdminRoutes =
    new AdminRoutes(
      dir,
      factors,
      sessions,
      tokens,
      apps,
      fedStore,
      new FederationService(fedStore, dir, audit, box, http, new JobLock(xa, "test"), cfg),
      auditStore,
      keys,
      me,
      login,
      claims,
      policies,
      audit,
      box,
      settings,
      new SiteIcon(http),
      domains,
      new UserUpdateStore(xa),
      auth,
      cfg
    )
}
