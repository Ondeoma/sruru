package sruru.api

import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.http4s.implicits.uri
import org.http4s.headers.{Cookie, Location}
import sruru.core.*
import sruru.db.*
import sruru.security.*
import sruru.shared.*

import java.nio.charset.StandardCharsets
import java.util.UUID

/**
 * MCP のリソースへの OAuth（RFC 8707 の resource）: Claude Code のような公開クライアントが、サービスの MCP 用の
 * アクセストークン（aud がリソースの URL・sub がリソースのアプリの決まり・スコープが「スラッグ:read/write」）を受け取る.
 * クライアントの印（mcp）・登録されたリソース・リソースのアプリの利用の制限・トークンの入口の resource の照合・同意の足し合わせ.
 * DB を使う（TEST_DATABASE_URL がなければ飛ばす）.
 */
class McpOAuthSpec extends DbSuite {

  private val Host = "auth.example.test"
  private val Cfg = ApiConfig(publicUrl = s"https://$Host", cookieSecure = true)
  private val Redirect = "http://127.0.0.1/callback"

  private final class Env(val st: TestStack) {
    import st.*

    def app: IO[HttpApp[IO]] =
      st.services().flatMap { sv =>
        import sv.*
        keys.ensure.as {
          val gate = new AuthGate(auth, apps, dir, policies, audit)
          val oidc =
            new OidcRoutes(apps, tokens, new DeviceStore(xa), sessions, dir, keys, claims, gate, auth, audit, http, cfg)
          val loginR = new LoginRoutes(
            login,
            new MagicLinkService(dir, login, sessions, factors, tokens, apps, audit, mail, cfg),
            new FederationService(fedStore, dir, audit, box, http, new sbirds.db.JobLock(xa, "test"), cfg),
            fedStore,
            auth,
            sessions,
            tokens,
            apps,
            dir,
            factors,
            settings,
            policies,
            audit,
            box,
            cfg
          )
          val resume = new ResumeRoutes(tokens, Map("oidc" -> oidc.resume), gate)
          domains.middleware((loginR.routes <+> oidc.routes <+> resume.routes).orNotFound)
        }
      }

    /** OIDC のアプリ. scopes に mcp を入れると、MCP のリソースを求められるクライアントになる. */
    def oidcApp(prefix: String,
                scopes: List[String],
                subMode: String = "id",
                consent: String = "implicit",
                mcpResource: Option[String] = None,
                restrictAccess: Boolean = false): IO[(Application, OidcClientConfig)] = {
      val now = java.time.Instant.now()
      val id = UUID.randomUUID()
      val slug = prefix + "-" + id.toString.take(8)
      val a = Application(
        id,
        slug,
        s"テストの$prefix",
        "",
        "oidc",
        true,
        None,
        false,
        None,
        false,
        Nil,
        restrictAccess,
        now,
        now,
        mcpResource = mcpResource
      )
      val c = OidcClientConfig(
        id,
        slug,
        None,
        List(Redirect),
        Nil,
        List("authorization_code", "refresh_token"),
        scopes,
        consent,
        subMode,
        "RS256",
        300,
        300,
        3600,
        false,
        None
      )
      apps.create(a, Some(c), None).map(r => (r.toOption.get, c))
    }

    def user: IO[(User, RequestCookie)] =
      for {
        u <- users.create(NewUser("mcp-" + UUID.randomUUID().toString.take(8), None, "MCP 太郎")).map(_.toOption.get)
        now <- IO.realTimeInstant
        t = Crypto.randomToken()
        bs <- sessions.createBrowser(Crypto.sha256(t), "127.0.0.1", None, now.plusSeconds(3600), "")
        _ <- sessions.upsertLogin(bs.id, u.id, List("pwd"), "127.0.0.1", None, now.plusSeconds(3600))
      } yield (u, RequestCookie(Cfg.cookieName, t))
  }

  private def withEnv(name: String)(body: Env => IO[Unit]): Unit =
    withDb(name)(xa => body(Env(new TestStack(xa, Cfg))))

  private val verifier = Crypto.randomToken()

  /** 実行ごとに違う MCP のリソースの URL（テストの DB に前の実行のアプリが残っていても重ならない）. */
  private val run = UUID.randomUUID().toString.take(8)
  private def r(name: String): String = s"https://$name-$run.example.test/mcp"

  private def authorize(app: HttpApp[IO],
                        c: OidcClientConfig,
                        ck: RequestCookie,
                        extra: (String, String)*): IO[String] =
    app.run(
      Request[IO](
        Method.GET,
        Uri.unsafeFromString("/oauth2/authorize").withQueryParams(Map(
          "client_id" -> c.clientId,
          "response_type" -> "code",
          "state" -> "st",
          "redirect_uri" -> "http://127.0.0.1:43123/callback",
          "code_challenge" -> Crypto.pkceS256(verifier),
          "code_challenge_method" -> "S256"
        ) ++ extra)
      ).putHeaders("Host" -> Host, Cookie(ck))
    ).map(r => r.headers.get[Location].map(_.uri.renderString).getOrElse(s"(${r.status.code})"))

  private def token(app: HttpApp[IO], fields: (String, String)*): IO[(Status, Json)] =
    app.run(
      Request[IO](Method.POST, uri"/oauth2/token").withEntity(UrlForm(fields*)).putHeaders("Host" -> Host)
    ).flatMap(r => r.as[Json].attempt.map(j => r.status -> j.getOrElse(Json.Null)))

  private def exchange(app: HttpApp[IO], c: OidcClientConfig, location: String, extra: (String, String)*) =
    token(
      app,
      (List(
        "grant_type" -> "authorization_code",
        "client_id" -> c.clientId,
        "code" -> Uri.unsafeFromString(location).params.getOrElse("code", ""),
        "redirect_uri" -> "http://127.0.0.1:43123/callback",
        "code_verifier" -> verifier
      ) ++ extra)*
    )

  private def str(j: Json, k: String): String = j.hcursor.get[String](k).getOrElse("")

  /** JWT の本体（署名は OidcRoutes の検証で確かめているので、ここでは中身だけを読む）. */
  private def claimsOf(jwt: String): Json =
    io.circe.parser.parse(
      new String(java.util.Base64.getUrlDecoder.decode(jwt.split('.')(1)), StandardCharsets.UTF_8)
    ).getOrElse(Json.Null)

  withEnv("resource を指定すると、aud がリソースの URL・sub がリソースのアプリの決まり・スコープが「スラッグ:read/write」のトークン") {
    env =>
      for {
        app <- env.app
        svc <-
          env.oidcApp("svc", List("openid"), subMode = "username", mcpResource = Some(r("svc")))
        cc <- env.oidcApp("claude", List("mcp", "offline_access"))
        u <- env.user
        // 末尾の / の違いは同じリソースとみなす. スコープを省くと、そのリソースのスコープをすべて求めたものとする
        loc <- authorize(app, cc._2, u._2, "resource" -> (r("svc") + "/"), "scope" -> "offline_access")
        _ = assert(loc.startsWith("http://127.0.0.1:43123/callback?code="), loc)
        t <- exchange(app, cc._2, loc, "resource" -> r("svc"))
        _ = assertEquals(t._1, Status.Ok, t._2.noSpaces)
        cl = claimsOf(str(t._2, "access_token"))
        _ = assertEquals(str(cl, "aud"), r("svc"))
        _ = assertEquals(str(cl, "sub"), u._1.username)
        _ = assertEquals(str(cl, "client_id"), cc._2.clientId)
        _ = assertEquals(
          str(cl, "scope").split(' ').toSet,
          Set("offline_access", s"${svc._1.slug}:read", s"${svc._1.slug}:write")
        )
        // refresh でも同じリソースに結び付いたトークン. 違うリソースを指定すると断る
        r1 <- token(
          app,
          "grant_type" -> "refresh_token",
          "client_id" -> cc._2.clientId,
          "refresh_token" -> str(t._2, "refresh_token")
        )
        _ = assertEquals(r1._1, Status.Ok, r1._2.noSpaces)
        _ = assertEquals(str(claimsOf(str(r1._2, "access_token")), "aud"), r("svc"))
        r2 <- token(
          app,
          "grant_type" -> "refresh_token",
          "client_id" -> cc._2.clientId,
          "refresh_token" -> str(r1._2, "refresh_token"),
          "resource" -> r("other")
        )
        _ = assertEquals((r2._1, str(r2._2, "error")), (Status.BadRequest, "invalid_target"))
        // 読むだけを求めれば、読むだけ
        loc2 <-
          authorize(app, cc._2, u._2, "resource" -> r("svc"), "scope" -> s"${svc._1.slug}:read")
        t2 <- exchange(app, cc._2, loc2)
        _ = assertEquals(str(claimsOf(str(t2._2, "access_token")), "scope"), s"${svc._1.slug}:read")
      } yield ()
  }

  withEnv("印（mcp）の無いクライアント・登録されていないリソースは invalid_target. ほかのリソースのスコープは出さない") { env =>
    for {
      app <- env.app
      svc <- env.oidcApp("svc", List("openid"), mcpResource = Some(r("svc2")))
      plain <- env.oidcApp("plain", List("openid"))
      cc <- env.oidcApp("claude", List("mcp"))
      u <- env.user
      a <- authorize(app, plain._2, u._2, "resource" -> r("svc2"))
      _ = assert(a.contains("error=invalid_target"), a)
      b <- authorize(app, cc._2, u._2, "resource" -> r("unknown"))
      _ = assert(b.contains("error=invalid_target"), b)
      // resource を付けずにリソースのスコープだけを求めても、出さない
      c <- authorize(app, cc._2, u._2, "scope" -> s"${svc._1.slug}:read")
      _ = assert(c.contains("error=invalid_scope"), c)
    } yield ()
  }

  withEnv("リソースのアプリに利用の制限があり、利用者がそのグループにいなければ、許可しない") { env =>
    for {
      app <- env.app
      _ <- env.oidcApp(
        "locked",
        List("openid"),
        mcpResource = Some(r("locked")),
        restrictAccess = true
      )
      cc <- env.oidcApp("claude", List("mcp"))
      u <- env.user
      a <- authorize(app, cc._2, u._2, "resource" -> r("locked"))
      _ = assert(!a.contains("code="), a)
    } yield ()
  }

  withEnv("MCP の同意は、リソースごとに足し合わせて残す（別のリソースに同意しても、前の同意は消えない）") { env =>
    import env.st.*
    def consent(app: HttpApp[IO], ck: RequestCookie, location: String): IO[Status] = {
      val req = UUID.fromString(Uri.unsafeFromString(location).params("req"))
      app.run(
        Request[IO](Method.POST, uri"/api/consent").withEntity(ConsentReq(req, true).asJson)
          .putHeaders("Host" -> Host, Cookie(ck), "X-Sruru" -> "1")
      ).map(_.status)
    }
    for {
      app <- env.app
      s1 <- env.oidcApp("one", List("openid"), mcpResource = Some(r("one")))
      s2 <- env.oidcApp("two", List("openid"), mcpResource = Some(r("two")))
      cc <- env.oidcApp("claude", List("mcp"), consent = "explicit")
      u <- env.user
      l1 <- authorize(app, cc._2, u._2, "resource" -> r("one"))
      _ = assert(l1.startsWith("/consent?req="), l1)
      _ <- consent(app, u._2, l1).map(assertEquals(_, Status.Ok))
      l2 <- authorize(app, cc._2, u._2, "resource" -> r("two"))
      _ = assert(l2.startsWith("/consent?req="), l2)
      _ <- consent(app, u._2, l2).map(assertEquals(_, Status.Ok))
      prev <- apps.consent(u._1.id, cc._1.id)
      _ = assertEquals(prev.toList.flatten.toSet, (McpScopes.of(s1._1.slug) ++ McpScopes.of(s2._1.slug)).toSet)
      // 同意済みのリソースは、もう同意の画面を出さない
      l3 <- authorize(app, cc._2, u._2, "resource" -> r("one"))
      _ = assert(l3.startsWith("http://127.0.0.1:43123/callback?code="), l3)
    } yield ()
  }
}
