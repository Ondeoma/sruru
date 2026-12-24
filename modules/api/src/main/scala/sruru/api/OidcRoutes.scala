package sruru.api

import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.http4s.client.Client
import org.http4s.headers.{Authorization, Location}
import sruru.shared.OAuthGrants
import sruru.core.*
import sruru.db.*
import sruru.security.*

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID

/**
 * OpenID Connect プロバイダ・OAuth 2.0 認可サーバー.
 * 認可コード（PKCE）・リフレッシュトークン（ローテーションと再利用の検出）・クライアントクレデンシャル・デバイスコード（RFC 8628. 開始と確認は DeviceRoutes）・
 * UserInfo・イントロスペクション（RFC 7662）・失効（RFC 7009）・RP からのログアウト・バックチャネルのログアウト.
 */
final class OidcRoutes(protected val apps: AppStore,
                       tokens: TokenStore,
                       devices: DeviceStore,
                       sessions: SessionStore,
                       dir: Directory,
                       keys: KeyService,
                       claims: Claims,
                       gate: AuthGate,
                       val auth: SessionAuth,
                       audit: AuditService,
                       http: Client[IO],
                       protected val cfg: ApiConfig) extends RouteSupport with OAuthEndpoint {

  private val sso = new SsoAccounts(apps, sessions, dir)

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case GET -> Root / ".well-known" / "openid-configuration" => getWellKnownOpenidConfiguration()
    case GET -> Root / ".well-known" / "oauth-authorization-server" => getWellKnownOauthAuthorizationServer()
    case GET -> Root / "oauth2" / "jwks" => getOauth2Jwks()
    case req @ (GET | POST) -> Root / "oauth2" / "authorize" => getOauth2Authorize(req)
    case req @ POST -> Root / "oauth2" / "token" => postOauth2Token(req)
    case req @ (GET | POST) -> Root / "oauth2" / "userinfo" => getOauth2Userinfo(req)
    case req @ POST -> Root / "oauth2" / "introspect" => postOauth2Introspect(req)
    case req @ POST -> Root / "oauth2" / "revoke" => postOauth2Revoke(req)
    case req @ (GET | POST) -> Root / "oauth2" / "logout" => getOauth2Logout(req)
    case OPTIONS -> Root / "oauth2" / _ => optionsOauth2()
  }

  private def getWellKnownOpenidConfiguration(): IO[Response[IO]] =
    cors(here(Ok(discovery)))

  private def getWellKnownOauthAuthorizationServer(): IO[Response[IO]] =
    cors(here(Ok(discovery)))

  private def getOauth2Jwks(): IO[Response[IO]] =
    cors(keys.jwks.flatMap(j => Ok(j).map(_.putHeaders("Cache-Control" -> "public, max-age=300"))))

  private def getOauth2Authorize(req: Request[IO]): IO[Response[IO]] =
    here(authorize(req))

  private def postOauth2Token(req: Request[IO]): IO[Response[IO]] =
    cors(here(token(req)))

  private def getOauth2Userinfo(req: Request[IO]): IO[Response[IO]] =
    cors(here(userinfo(req)))

  private def postOauth2Introspect(req: Request[IO]): IO[Response[IO]] =
    here(introspect(req))

  private def postOauth2Revoke(req: Request[IO]): IO[Response[IO]] =
    here(revoke(req))

  private def getOauth2Logout(req: Request[IO]): IO[Response[IO]] =
    here(endSession(req))

  private def optionsOauth2(): IO[Response[IO]] =
    cors(IO.pure(Response[IO](Status.NoContent).putHeaders("Access-Control-Allow-Methods" -> "GET, POST")))

  private val SupportedScopes = List("openid", "profile", "email", "phone", "groups", "offline_access")

  // ------------------------------------------------------------------ 補助

  /** クライアントへ結果を返す（query か form_post）. */
  private def toClient(redirectUri: String, mode: String, params: List[(String, String)]): IO[Response[IO]] =
    if mode == "form_post" then formPage(redirectUri, params, None)
    else {
      val base = Uri.unsafeFromString(redirectUri)
      IO.pure(Response[IO](Status.SeeOther).putHeaders(
        Location(params.foldLeft(base)((u, kv) => u.withQueryParam(kv._1, kv._2))),
        "Cache-Control" -> "no-store"
      ))
    }

  /**
   * POST するフォームの画面. question がなければすぐに送信し、あれば問いとボタンを見せる.
   * after は、送信した後にリダイレクトで戻す先（ログアウト後の URI）. CSP の form-action は送信後のリダイレクトにも効くので
   * （Chromium）、送り先・戻り先がネイティブアプリのカスタムスキームのときは、そのスキームだけを足す（「*」は http・https などにしか合わない）.
   */
  private def formPage(action: String,
                       params: List[(String, String)],
                       question: Option[String],
                       after: Option[String] = None): IO[Response[IO]] = {
    val nonce = Crypto.randomToken(12)
    def esc(s: String) = Html.escape(s)
    val inputs = params.map((k, v) => s"""<input type="hidden" name="${esc(k)}" value="${esc(v)}">""").mkString
    val body = question match {
      case None => s"""<form method="post" action="${esc(
                       action
                     )}">$inputs<noscript><button type="submit">続ける</button></noscript></form>
                      |<script nonce="$nonce">document.forms[0].submit()</script>""".stripMargin
      case Some(q) => s"""<form method="post" action="${esc(action)}">$inputs<p>${esc(
            q
          )}</p><button type="submit">はい</button></form>"""
    }
    val html =
      s"""<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
         |<title>sruru</title></head><body>$body</body></html>""".stripMargin
    val schemes = (action :: after.toList).flatMap(OidcRoutes.customScheme).distinct.map(x => s" $x:").mkString
    IO.pure(sbirds.http.HttpParts.html(
      html,
      csp = Some(s"default-src 'none'; script-src 'nonce-$nonce'; form-action *$schemes"),
      noStore = true
    ))
  }

  // ------------------------------------------------------------------ メタデータ

  def discovery(using Here): Json = Json.obj(
    "issuer" -> iss.asJson,
    "authorization_endpoint" -> s"$iss/oauth2/authorize".asJson,
    "token_endpoint" -> s"$iss/oauth2/token".asJson,
    "userinfo_endpoint" -> s"$iss/oauth2/userinfo".asJson,
    "jwks_uri" -> s"$iss/oauth2/jwks".asJson,
    "end_session_endpoint" -> s"$iss/oauth2/logout".asJson,
    "introspection_endpoint" -> s"$iss/oauth2/introspect".asJson,
    "revocation_endpoint" -> s"$iss/oauth2/revoke".asJson,
    "device_authorization_endpoint" -> s"$iss/oauth2/device_authorization".asJson,
    "response_types_supported" -> List("code").asJson,
    "response_modes_supported" -> List("query", "form_post").asJson,
    "grant_types_supported" -> OAuthGrants.all.asJson,
    "subject_types_supported" -> List("public").asJson,
    "id_token_signing_alg_values_supported" -> Jose.SigningAlgs.asJson,
    "scopes_supported" -> SupportedScopes.asJson,
    "token_endpoint_auth_methods_supported" -> List("client_secret_basic", "client_secret_post", "none").asJson,
    "code_challenge_methods_supported" -> List("S256").asJson,
    "claims_supported" -> List(
      "sub",
      "iss",
      "aud",
      "exp",
      "iat",
      "auth_time",
      "nonce",
      "amr",
      "sid",
      "name",
      "given_name",
      "family_name",
      "preferred_username",
      "picture",
      "email",
      "email_verified",
      "phone_number",
      "groups",
      "locale",
      "zoneinfo",
      "updated_at"
    ).asJson,
    "prompt_values_supported" -> List("none", "login", "consent", "select_account").asJson,
    "authorization_response_iss_parameter_supported" -> true.asJson,
    "backchannel_logout_supported" -> true.asJson,
    "backchannel_logout_session_supported" -> true.asJson,
    "claims_parameter_supported" -> false.asJson,
    "request_parameter_supported" -> false.asJson
  )

  // ------------------------------------------------------------------ 認可

  private def authorize(req: Request[IO])(using h: Here): IO[Response[IO]] =
    params(req).flatMap { p =>
      p.get("client_id").fold(gate.errorPage(ErrorCode.OidcClientIdMissing))(cid =>
        apps.byClientId(cid).flatMap {
          case None => gate.errorPage(ErrorCode.SsoClientUnknown)
          case Some((app, c)) =>
            val redirect = p.get("redirect_uri").orElse(c.redirectUris match {
              case List(one) => Some(one); case _ => None
            })
            // 完全一致. 公開クライアント（ネイティブアプリ）のループバックだけ、ポートの違いを許す（RFC 8252 7.3）.
            // 以後は実際に要求された値を使う（認可コードに結び付け、トークンの交換では完全一致で確かめる）
            redirect.filter(RedirectUris.matches(c.redirectUris, _, c.isPublic)) match {
              case None => gate.errorPage(ErrorCode.OidcRedirectUriUnregistered)
              case Some(ru) =>
                val mode = p.get("response_mode").filter(_ == "form_post").getOrElse("query")
                val state = p.get("state").toList.map("state" -> _)
                def back(e: String, d: String) =
                  toClient(ru, mode, List("error" -> e, "error_description" -> d, "iss" -> iss) ++ state)
                val requested = scopeList(p.getOrElse("scope", ""))
                mcpTarget(c, p.get("resource")).flatMap {
                  case Left(e) => back(e.error, e.description)
                  case Right(target) =>
                    val scopes = grantable(c, target, requested)
                    authorizeChecked(req, p, app, c, ru, mode, state, requested, scopes, target, back)
                }
            }
        }
      )
    }

  /**
   * resource（RFC 8707）で指定された MCP のリソースのアプリ. 指定が無ければ None.
   * MCP のスコープ（McpScopes.Marker）を許したクライアントで、登録されたリソースのときだけ通す.
   */
  private def mcpTarget(c: OidcClientConfig, resource: Option[String]): IO[Either[OAuthError, Option[Application]]] =
    resource.filter(_.nonEmpty) match {
      case None => IO.pure(Right(None))
      case Some(_) if !c.scopes.contains(McpScopes.Marker) =>
        IO.pure(Left(OAuthError("invalid_target", "このクライアントには resource を指定できません")))
      case Some(r) => McpResource.normalize(r).flatTraverse(apps.byMcpResource).map {
          case Some(a) if a.enabled => Right(Some(a))
          case _ => Left(OAuthError("invalid_target", s"resource が登録されたものではありません: $r"))
        }
    }

  /**
   * 許せるスコープ. クライアントの設定にあるもの（Marker の mcp は除く）と、リソースがあればそのリソースのスコープ.
   * リソースを指定してそのスコープを求めていなければ、そのリソースのスコープをすべて求めたものとする.
   */
  private def grantable(c: OidcClientConfig, target: Option[Application], requested: List[String]): List[String] = {
    val plain = requested.filter(s => c.scopes.contains(s) && s != McpScopes.Marker && !McpScopes.is(s))
    target.fold(plain) { t =>
      val own = McpScopes.of(t.slug)
      val asked = requested.filter(own.contains)
      plain ++ (if asked.isEmpty then own else asked)
    }
  }

  private def authorizeChecked(req: Request[IO],
                               p: Map[String, String],
                               app: Application,
                               c: OidcClientConfig,
                               ru: String,
                               mode: String,
                               state: List[(String, String)],
                               requested: List[String],
                               scopes: List[String],
                               target: Option[Application],
                               back: (String, String) => IO[Response[IO]])(using h: Here): IO[Response[IO]] =
    if !app.enabled then back("access_denied", "このアプリケーションは無効です")
    else if !p.get("response_type").contains("code") then
      back("unsupported_response_type", "response_type は code だけです")
    else if !c.grantTypes.contains("authorization_code") then back("unauthorized_client", "認可コードは使えません")
    else if p.contains("request") || p.contains("request_uri") then
      back("request_not_supported", "request は使えません")
    else if c.isPublic && !p.contains("code_challenge") then
      back("invalid_request", "公開クライアントには PKCE（code_challenge）が必要です")
    else if p.get("code_challenge_method").exists(_ != "S256") then
      back("invalid_request", "code_challenge_method は S256 だけです")
    else if requested.nonEmpty && scopes.isEmpty then back("invalid_scope", "使えるスコープがありません")
    else {
      val stored = Json.fromFields(p.view.filterKeys(Set(
        "client_id",
        "state",
        "nonce",
        "code_challenge",
        "prompt",
        "max_age",
        "login_hint",
        "acr_values",
        "ui_locales"
      ).contains).toList.map((k, v) => k -> v.asJson) ++
        List(
          "redirect_uri" -> ru.asJson,
          "response_mode" -> mode.asJson,
          "scope" -> scopes.mkString(" ").asJson
        ) ++ target.map(t => "resource" -> t.id.toString.asJson).toList)
      // login_hint がこのブラウザでログインしているアカウント（そのクライアントの sub）なら、それを使用中にする
      // （サービスの画面でのアカウントの切り替え・sruru の使用中のアカウントに合わせた入り直し）
      val switch = p.get("login_hint").filter(_.nonEmpty).traverse_(hint =>
        auth.browser(req).flatMap(_.traverse_(bs => sso.switchByHint(bs, c, hint)))
      )
      switch *> Time.now.flatMap(now =>
        tokens.createRequest(app.id, "oidc", stored, AuthRequests.expires(now), h.domain)
      ).flatMap(r => resumeHere(req, r))
    }

  /**
   * ログインの関門. MCP のリソースを指定した要求は、クライアントのアプリに加えて、リソースのアプリの決まり
   * （有効・IP の制限・グループの制限・2 段階認証の必須）も満たすこと（そのサービスに入るのと同じ決まりにする）.
   */
  private def gateWithResource(req: Request[IO],
                               r: AuthRequest,
                               app: Application,
                               opts: GateOpts,
                               resource: Option[String]): IO[Gate] =
    gate.check(req, r, app, opts).flatMap {
      case p: Gate.Proceed =>
        resource.flatMap(s => scala.util.Try(UUID.fromString(s)).toOption).fold(IO.pure[Gate](p))(rid =>
          apps.find(rid).flatMap {
            case Some(ra) => gate.check(req, r, ra, opts)
            case None => IO.pure(Gate.Deny("access_denied", ErrorCode.AppUnavailable, ErrorCode.AppUnavailable.message))
          }
        )
      case other => IO.pure(other)
    }

  /** ログイン・同意の後に、認可コードを発行してクライアントへ戻す. */
  def resume(req: Request[IO], r: AuthRequest): IO[Response[IO]] = here(resumeHere(req, r))

  private def resumeHere(req: Request[IO], r: AuthRequest)(using h: Here): IO[Response[IO]] = {
    val pc = r.params.hcursor
    def str(k: String) = pc.get[String](k).toOption
    (apps.find(r.appId), apps.oidc(r.appId)).tupled.flatMap {
      case (Some(app), Some(c)) =>
        val ru = str("redirect_uri").get
        val mode = str("response_mode").getOrElse("query")
        val state = str("state").toList.map("state" -> _)
        val prompt = str("prompt").toList.flatMap(_.split(' ')).toSet
        val scopes = str("scope").toList.flatMap(_.split(' ').filter(_.nonEmpty))
        def back(e: String, d: String) = tokens.deleteRequest(r.id) *>
          toClient(ru, mode, List("error" -> e, "error_description" -> d, "iss" -> iss) ++ state)
        // prompt=login は、要求を受けた後にログインしていれば満たす（AuthGate が認証の時刻で判定する）
        val opts =
          GateOpts(prompt("login"), prompt("none"), str("max_age").flatMap(_.toLongOption), prompt("select_account"))
        gateWithResource(req, r, app, opts, str("resource")).flatMap {
          case Gate.Interact(_, e) if prompt("none") => back(e, "画面での操作が必要です")
          case Gate.Interact(path, _) => gate.redirect(path)
          case d: Gate.Deny =>
            if prompt("none") then back(d.error, d.message) else tokens.deleteRequest(r.id) *> gate.errorPage(d)
          case Gate.Proceed(bs, _, user, _) if AuthRequests.markedBy(r, "deniedBy", bs, user.id) =>
            back("access_denied", "利用者が許可しませんでした")
          case Gate.Proceed(bs, login, user, m) =>
            val consented = AuthRequests.markedBy(r, "consentedBy", bs, user.id)
            apps.consent(user.id, app.id).flatMap { prev =>
              val needConsent = !consented &&
                (prompt("consent") || (c.consent == "explicit" && !scopes.forall(s => prev.exists(_.contains(s)))))
              if needConsent && prompt("none") then back("consent_required", "同意が必要です")
              else if needConsent then gate.redirect(s"/consent?req=${r.id}")
              else
                for {
                  now <- Time.now
                  code = Crypto.randomToken()
                  _ <- tokens.createCode(
                    Crypto.sha256(code),
                    AuthCode(
                      app.id,
                      user.id,
                      Some(login.id),
                      ru,
                      scopes,
                      str("nonce"),
                      str("code_challenge"),
                      str("code_challenge").map(_ => "S256"),
                      login.authTime,
                      login.amr,
                      now.plusSeconds(60),
                      None,
                      h.domain
                    )
                  )
                  _ <- tokens.deleteRequest(r.id)
                  c0 <- auth.reqCtx(req)
                  _ <- audit.log(
                    c0,
                    Some(user),
                    "oidc",
                    "app.authorize",
                    audit.appTarget(app),
                    detail = Json.obj("scopes" -> scopes.asJson)
                  )
                  _ <- Site.host.flatMap(apps.touchUsage(user.id, app.id, _))
                  res <- toClient(ru, mode, List("code" -> code, "iss" -> iss) ++ state)
                } yield res
            }
        }
      case _ => gate.errorPage(ErrorCode.AppNotFound)
    }
  }

  // ------------------------------------------------------------------ トークン

  private def accessToken(app: Option[Application],
                          c: OidcClientConfig,
                          sub: String,
                          userId: Option[UUID],
                          loginId: Option[UUID],
                          scopes: List[String],
                          now: Instant,
                          aud: Option[String] = None)(using h: Here): IO[(String, Int)] = {
    val jti = UUID.randomUUID()
    val exp = now.plusSeconds(c.accessTokenTtl.toLong)
    keys.active(c.signingAlg).flatMap { k =>
      val jwt = Jose.sign(
        k,
        Json.obj(
          "iss" -> iss.asJson,
          "sub" -> sub.asJson,
          "aud" -> aud.getOrElse(c.clientId).asJson,
          "client_id" -> c.clientId.asJson,
          "scope" -> scopes.mkString(" ").asJson,
          "iat" -> now.getEpochSecond.asJson,
          "exp" -> exp.getEpochSecond.asJson,
          "jti" -> jti.toString.asJson,
          "sid" -> loginId.map(_.toString).asJson
        ),
        "at+jwt"
      )
      tokens.recordAccess(AccessTokenRow(jti, app.map(_.id), userId, loginId, scopes, exp, None, h.domain)).as((
        jwt,
        c.accessTokenTtl
      ))
    }
  }

  /** at_hash. ML-DSA は OIDC に決まりが無いので、RS256・ES256 と同じ SHA-256 の左半分にする（sbirds の RP は確かめない）. */
  private def atHash(at: String, alg: String): String = {
    val d = java.security.MessageDigest.getInstance("SHA-256").digest(at.getBytes(StandardCharsets.US_ASCII))
    Crypto.b64url.encodeToString(d.take(d.length / 2))
  }

  /** 発行したトークンを数える（protocol = oidc（ID トークンあり）・oauth2）. */
  private def issued(grant: String, protocol: String): IO[Unit] =
    sbirds.observe.Metrics.count("sruru.tokens.issued", "grant_type" -> grant, "protocol" -> protocol)

  /** ユーザーに対するトークン一式（アクセストークン・ID トークン・リフレッシュトークン）. */
  private def issue(grant: String,
                    app: Application,
                    c: OidcClientConfig,
                    u: User,
                    loginId: Option[UUID],
                    scopes: List[String],
                    authTime: Instant,
                    amr: List[String],
                    nonce: Option[String],
                    family: Option[UUID],
                    now: Instant,
                    resource: Option[String] = None)(using h: Here): IO[Either[OAuthError, Json]] =
    mcpBinding(scopes, u, resource).flatMap(_.traverse { mcp =>
      issueBound(grant, app, c, u, loginId, scopes, authTime, amr, nonce, family, now, mcp)
    })

  /**
   * MCP のスコープを含むトークンの結び付け先（aud にするリソースの URL と、そのリソースのアプリの決まりで作った sub）.
   * 1 つのトークンは 1 つのリソースだけ. リソースのアプリが無効になった・その利用者が使えなくなったときは出さない.
   * トークンの入口で resource が来たら、結び付けたものと同じであること.
   */
  private def mcpBinding(scopes: List[String],
                         u: User,
                         resource: Option[String]): IO[Either[OAuthError, Option[(String, String)]]] =
    if !scopes.exists(McpScopes.is) then
      IO.pure(Either.cond(resource.forall(_.isEmpty), None, OAuthError("invalid_target", "resource を指定できません")))
    else
      McpScopes.slugOf(scopes).flatTraverse(apps.bySlug).flatMap {
        case Some(ra) if ra.mcpResource.isDefined =>
          val aud = ra.mcpResource.get
          if resource.filter(_.nonEmpty).exists(r => !McpResource.normalize(r).contains(aud)) then
            IO.pure(Left(OAuthError("invalid_target", "resource が許可したものと違います")))
          else
            stillAllowed(ra, u).flatMap {
              case false => IO.pure(Left(OAuthError("invalid_grant", s"「${ra.name}」は使えなくなりました")))
              case true => apps.oidc(ra.id).map(rc =>
                  Right(Some(aud -> rc.fold(u.id.toString)(claims.sub(u, _))))
                )
            }
        case _ => IO.pure(Left(OAuthError("invalid_target", "MCP のリソースが見つかりません")))
      }

  private def issueBound(grant: String,
                         app: Application,
                         c: OidcClientConfig,
                         u: User,
                         loginId: Option[UUID],
                         scopes: List[String],
                         authTime: Instant,
                         amr: List[String],
                         nonce: Option[String],
                         family: Option[UUID],
                         now: Instant,
                         mcp: Option[(String, String)])(using h: Here): IO[Json] =
    for {
      m <- dir.membership(u)
      sub = claims.sub(u, c)
      // MCP のリソース向けは、aud をリソースの URL に、sub をそのリソースのアプリの決まりで作ったものにする
      att <- accessToken(Some(app), c, mcp.fold(sub)(_._2), Some(u.id), loginId, scopes, now, mcp.map(_._1))
      (at, ttl) = att
      idToken <- if !scopes.contains("openid") then IO.pure(None)
      else
        (claims.build(u, m, app, c, scopes.toSet), keys.active(c.signingAlg)).mapN {
          (cl, k) =>
            Some(Jose.sign(
              k,
              cl.deepMerge(Json.obj(
                "iss" -> iss.asJson,
                "aud" -> c.clientId.asJson,
                "azp" -> c.clientId.asJson,
                "iat" -> now.getEpochSecond.asJson,
                "exp" -> now.plusSeconds(c.idTokenTtl.toLong).getEpochSecond.asJson,
                "auth_time" -> authTime.getEpochSecond.asJson,
                "nonce" -> nonce.asJson,
                "amr" -> amr.asJson,
                "sid" -> loginId.map(_.toString).asJson,
                "at_hash" -> atHash(at, k.alg).asJson
              ))
            ))
        }
      refresh <- if !c.grantTypes.contains("refresh_token") then IO.pure(None)
      else {
        val t = Crypto.randomToken()
        tokens.createRefresh(
          Crypto.sha256(t),
          family.getOrElse(UUID.randomUUID()),
          app.id,
          u.id,
          if scopes.contains("offline_access") then None else loginId,
          scopes,
          authTime,
          amr,
          now.plusSeconds(c.refreshTokenTtl.toLong),
          h.domain
        ).as(Some(t))
      }
      _ <- issued(grant, if idToken.isDefined then "oidc" else "oauth2")
    } yield Json.obj(
      "access_token" -> at.asJson,
      "token_type" -> "Bearer".asJson,
      "expires_in" -> ttl.asJson,
      "scope" -> scopes.mkString(" ").asJson,
      "id_token" -> idToken.asJson,
      "refresh_token" -> refresh.asJson
    ).dropNullValues

  /** アプリを使い続けてよいか（無効化・グループからの除外を反映する）. */
  private def stillAllowed(app: Application, u: User): IO[Boolean] =
    if u.disabled || !app.enabled then IO.pure(false)
    else if !app.restrictAccess then IO.pure(true)
    else
      (apps.accessGroups(app.id), dir.membership(u)).mapN((gs, m) => gs.exists(m.ids.contains))

  /** ログインに結び付いたトークンなら、そのログインが続いているか（期限切れ・無操作で終わったログインのトークンは使わせない）. */
  private def loginAlive(loginId: Option[UUID], now: Instant): IO[Boolean] =
    loginId.fold(IO.pure(true))(id => sessions.login(id).map(_.exists(_.expiresAt.isAfter(now))))

  /** 認可コード・device_code から発行するリフレッシュトークンの系列（コードの再利用のとき、その系列をまとめて失効させる）. */
  private def codeFamily(code: String): UUID = UUID.nameUUIDFromBytes(Crypto.sha256("sruru-code-family:" + code))

  private val Grants = OAuthGrants.all.toSet

  /** トークンのエンドポイント. スパン・メトリクスには grant_type と結果だけを載せる（コード・トークン・クライアントシークレットは載せない）. */
  private def token(req: Request[IO])(using Here): IO[Response[IO]] =
    params(req).flatMap { f =>
      val grant = f.getOrElse("grant_type", "")
      val label = if Grants(grant) then grant else "other"
      sbirds.observe.Telemetry.span("oauth.token", "grant_type" -> label)(tokenFor(req, f, grant)).flatTap(r =>
        IO.whenA(!r.status.isSuccess)(sbirds.observe.Metrics.count(
          "sruru.tokens.rejected",
          "grant_type" -> label,
          "status" -> r.status.code.toString
        ))
      )
    }

  private def tokenFor(req: Request[IO], f: Map[String, String], grant: String)(using h: Here): IO[Response[IO]] =
    clientAuth(req, f).flatMap {
      case Left(e) => oauthErr(e)
      case Right((app, c)) =>
        if !c.grantTypes.contains(grant) then oauthErr(OAuthError("unauthorized_client", s"$grant は使えません"))
        else
          Time.now.flatMap { now =>
            grant match {
              case "authorization_code" =>
                f.get("code").fold(oauthErr(OAuthError("invalid_request", "code がありません"))) { code =>
                  tokens.useCode(Crypto.sha256(code), app.id, now, h.domain).flatMap {
                    case None => oauthErr(OAuthError("invalid_grant", "認可コードが無効か期限切れです"))
                    case Some(Left(used)) =>
                      // 認可コードの再利用: そのコードで発行したトークン（系列ごと. offline_access も）を失効させる
                      tokens.revokeCodeFamily(used.appId, used.userId, used.loginId, codeFamily(code)) *>
                        oauthErr(OAuthError("invalid_grant", "認可コードはすでに使われています"))
                    case Some(Right(ac)) =>
                      // PKCE なしで出したコードに code_verifier が付いてきたら拒否する（PKCE のダウングレード）
                      val pkceOk = ac.codeChallenge match {
                        case Some(ch) =>
                          f.get("code_verifier").exists(v => Crypto.constantTimeEquals(Crypto.pkceS256(v), ch))
                        case None => !f.contains("code_verifier")
                      }
                      if ac.appId != app.id then oauthErr(OAuthError("invalid_grant", "別のクライアントの認可コードです"))
                      else if !f.get("redirect_uri").forall(_ == ac.redirectUri) then
                        oauthErr(OAuthError("invalid_grant", "redirect_uri が一致しません"))
                      else if !pkceOk then oauthErr(OAuthError("invalid_grant", "code_verifier が一致しません"))
                      else
                        dir.users.find(ac.userId).flatMap {
                          case Some(u) if !u.disabled =>
                            issue(
                              grant,
                              app,
                              c,
                              u,
                              ac.loginId,
                              ac.scopes,
                              ac.authTime,
                              ac.amr,
                              ac.nonce,
                              Some(codeFamily(code)),
                              now,
                              f.get("resource")
                            ).flatMap(_.fold(oauthErr, json))
                          case _ => oauthErr(OAuthError("invalid_grant", "ユーザーが無効です"))
                        }
                  }
                }
              case "refresh_token" =>
                f.get("refresh_token").fold(oauthErr(OAuthError("invalid_request", "refresh_token がありません"))) { rt =>
                  tokens.refresh(Crypto.sha256(rt)).flatMap {
                    // ほかのドメインで出したリフレッシュトークンは「ない」ものとして扱う
                    case Some(t)
                        if t.appId == app.id && t.domain == h.domain && t.revokedAt.isEmpty &&
                          t.expiresAt.isAfter(now) =>
                      if t.usedAt.isDefined then
                        // 再利用（盗まれた可能性）: 系列ごと失効させる
                        tokens.revokeFamilyWithAccess(t) *>
                          oauthErr(OAuthError("invalid_grant", "リフレッシュトークンはすでに使われています"))
                      else
                        dir.users.find(t.userId).flatMap {
                          case Some(u) =>
                            (stillAllowed(app, u), loginAlive(t.loginId, now)).tupled.flatMap {
                              case (_, false) =>
                                tokens.revokeFamily(t.family) *> oauthErr(OAuthError("invalid_grant", "ログインが終わっています"))
                              case (false, _) => tokens.revokeFamily(t.family) *>
                                  oauthErr(OAuthError("invalid_grant", "このアプリケーションは使えなくなりました"))
                              case (true, true) =>
                                val narrowed = f.get("scope").map(_.split(' ').filter(_.nonEmpty).toList)
                                val scopes = narrowed.fold(t.scopes)(_.filter(t.scopes.contains))
                                // 出せるかを確かめてから使ったことにする（resource の誤りだけで、使える refresh_token を失わせない）
                                mcpBinding(scopes, u, f.get("resource")).flatMap {
                                  case Left(e) => oauthErr(e)
                                  case Right(mcp) => tokens.markRefreshUsed(t.id, now).flatMap {
                                      case false =>
                                        oauthErr(OAuthError("invalid_grant", "リフレッシュトークンはすでに使われています"))
                                      case true => issueBound(
                                          grant,
                                          app,
                                          c,
                                          u,
                                          t.loginId,
                                          scopes,
                                          t.authTime,
                                          t.amr,
                                          None,
                                          Some(t.family),
                                          now,
                                          mcp
                                        ).flatMap(json)
                                    }
                                }
                            }
                          case None => oauthErr(OAuthError("invalid_grant", "ユーザーが見つかりません"))
                        }
                    case _ => oauthErr(OAuthError("invalid_grant", "リフレッシュトークンが無効か期限切れです"))
                  }
                }
              case "client_credentials" =>
                if c.isPublic then oauthErr(OAuthError("unauthorized_client", "公開クライアントでは使えません"))
                else {
                  val requested = f.get("scope").map(_.split(' ').filter(_.nonEmpty).toList).getOrElse(c.scopes)
                  val scopes = requested.filter(s => c.scopes.contains(s) && !Set("openid", "offline_access")(s))
                  accessToken(Some(app), c, c.clientId, None, None, scopes, now).flatTap(_ =>
                    issued("client_credentials", "oauth2")
                  ).flatMap((at, ttl) =>
                    json(Json.obj(
                      "access_token" -> at.asJson,
                      "token_type" -> "Bearer".asJson,
                      "expires_in" -> ttl.asJson,
                      "scope" -> scopes.mkString(" ").asJson
                    ))
                  )
                }
              case OAuthGrants.DeviceCode =>
                f.get("device_code").fold(oauthErr(OAuthError("invalid_request", "device_code がありません")))(dc =>
                  deviceToken(app, c, dc, now)
                )
              case _ => oauthErr(OAuthError("unsupported_grant_type", s"$grant は使えません"))
            }
          }
    }

  /**
   * デバイスフロー（RFC 8628 3.4・3.5）: 端末からのポーリング. 利用者が許可するまでは authorization_pending、
   * 間隔より早ければ slow_down（以後の間隔を 5 秒延ばす）. 許可済みなら1回だけトークンを発行する.
   */
  private def deviceToken(app: Application, c: OidcClientConfig, deviceCode: String, now: Instant)(using
    h: Here): IO[Response[IO]] =
    devices.poll(Crypto.sha256(deviceCode), app.id, h.domain, now, DeviceFlow.SlowDownSeconds).flatMap {
      case DevicePoll.Unknown => oauthErr(OAuthError("invalid_grant", "device_code が無効です"))
      case DevicePoll.Expired => oauthErr(OAuthError("expired_token", "device_code の有効期限が切れました。最初からやり直してください"))
      case DevicePoll.SlowDown(n) => oauthErr(OAuthError("slow_down", s"ポーリングが早すぎます。${n} 秒以上あけてください"))
      case DevicePoll.Pending => oauthErr(OAuthError("authorization_pending", "利用者の許可を待っています"))
      case DevicePoll.Denied => oauthErr(OAuthError("access_denied", "利用者が許可しませんでした"))
      case DevicePoll.Reused(d) =>
        // device_code の再利用: その device_code で発行したトークン（系列ごと. offline_access も）を失効させる
        d.userId.traverse_(uid => tokens.revokeCodeFamily(d.appId, uid, d.loginId, codeFamily(deviceCode))) *>
          oauthErr(OAuthError("invalid_grant", "device_code はすでに使われています"))
      case DevicePoll.Approved(d) =>
        d.userId.flatTraverse(dir.users.find).map(_.zip(d.authTime)).flatMap {
          case Some((u, authTime)) =>
            // 許可からポーリングまでの間に、無効化・グループからの除外・ログアウトがあれば発行しない
            (stillAllowed(app, u), loginAlive(d.loginId, now)).tupled.flatMap {
              case (true, true) =>
                issue(
                  OAuthGrants.DeviceCode,
                  app,
                  c,
                  u,
                  d.loginId,
                  d.scopes,
                  authTime,
                  d.amr,
                  None,
                  Some(codeFamily(deviceCode)),
                  now
                ).flatMap(_.fold(oauthErr, json))
              case _ => oauthErr(OAuthError("access_denied", "このアプリケーションは使えなくなりました"))
            }
          case None => oauthErr(OAuthError("access_denied", "ユーザーが無効です"))
        }
    }

  // ------------------------------------------------------------------ アクセストークンの検証

  /** このホスト名（issuer）で発行したアクセストークン（署名・期限・失効を確かめる）. */
  private def verifyAccess(at: String)(using Here): IO[Option[(Json, AccessTokenRow)]] =
    keys.publicJwks.flatMap { ks =>
      val ok = for {
        h <- Jose.header(at).toOption
        _ <- Option.when(h.hcursor.get[String]("typ").toOption.contains("at+jwt"))(())
        cl <- Jose.verify(at, ks).toOption
        _ <- Option.when(cl.hcursor.get[String]("iss").toOption.contains(iss))(())
        jti <- cl.hcursor.get[String]("jti").toOption.flatMap(s => scala.util.Try(UUID.fromString(s)).toOption)
      } yield (cl, jti)
      ok.fold(IO.pure(None)) {
        (cl, jti) =>
          (tokens.access(jti), Time.now).mapN((row, now) =>
            row.filter(r => r.revokedAt.isEmpty && r.expiresAt.isAfter(now)).map(cl -> _)
          )
      }
    }

  private def bearer(req: Request[IO], form: Map[String, String]): Option[String] =
    req.headers.get[Authorization].collect { case Authorization(Credentials.Token(AuthScheme.Bearer, t)) => t }.orElse(
      form.get("access_token").filter(_ => req.method == Method.POST)
    )

  private def userinfo(req: Request[IO])(using Here): IO[Response[IO]] =
    params(req).flatMap { f =>
      def unauthorized(e: String) =
        IO.pure(Response[IO](Status.Unauthorized).putHeaders(
          "WWW-Authenticate" -> s"""Bearer error="$e"""",
          "Cache-Control" -> "no-store"
        ))
      bearer(req, f).fold(unauthorized("invalid_token"))(at =>
        verifyAccess(at).flatMap {
          case None => unauthorized("invalid_token")
          case Some((_, row)) if !row.scopes.contains("openid") =>
            IO.pure(Response[IO](Status.Forbidden).putHeaders("WWW-Authenticate" ->
              """Bearer error="insufficient_scope""""))
          case Some((_, row)) =>
            (
              row.userId.flatTraverse(dir.users.find),
              row.appId.flatTraverse(apps.find),
              row.appId.flatTraverse(apps.oidc)
            ).tupled.flatMap {
              case (Some(u), Some(app), Some(c)) =>
                stillAllowed(app, u).flatMap {
                  case true =>
                    dir.membership(u).flatMap(m => claims.build(u, m, app, c, row.scopes.toSet)).flatMap(json)
                  case false => unauthorized("invalid_token")
                }
              case _ => unauthorized("invalid_token")
            }
        }
      )
    }

  private def introspect(req: Request[IO])(using h: Here): IO[Response[IO]] =
    params(req).flatMap { f =>
      clientAuth(req, f).flatMap {
        case Left(e) => oauthErr(e)
        case Right((app, c)) =>
          val inactive = json(Json.obj("active" -> false.asJson))
          f.get("token").fold(oauthErr(OAuthError("invalid_request", "token がありません"))) { t =>
            verifyAccess(t).flatMap {
              case Some((cl, row)) if row.appId.contains(app.id) =>
                row.userId.flatTraverse(dir.users.find).flatMap { u =>
                  // ユーザーのトークンは、ユーザー・アプリ・グループの今の状態で判定する（クライアントクレデンシャルはアプリの有効だけ）
                  u.fold(IO.pure(row.userId.isEmpty && app.enabled))(stillAllowed(app, _)).map(ok => (u, ok))
                }.flatMap {
                  (u, ok) =>
                    if !ok then inactive
                    else
                      json(Json.obj(
                        "active" -> true.asJson,
                        "scope" -> row.scopes.mkString(" ").asJson,
                        "client_id" -> c.clientId.asJson,
                        "username" -> u.map(_.username).asJson,
                        "token_type" -> "Bearer".asJson,
                        "exp" -> cl.hcursor.get[Long]("exp").toOption.asJson,
                        "iat" -> cl.hcursor.get[Long]("iat").toOption.asJson,
                        "sub" -> cl.hcursor.get[String]("sub").toOption.asJson,
                        "aud" -> c.clientId.asJson,
                        "iss" -> iss.asJson,
                        "jti" -> row.jti.toString.asJson
                      ).dropNullValues)
                }
              case Some(_) => inactive
              case None =>
                (tokens.refresh(Crypto.sha256(t)), Time.now).tupled.flatMap {
                  case (Some(rt), now)
                      if rt.appId == app.id && rt.domain == h.domain && rt.revokedAt.isEmpty && rt.usedAt.isEmpty &&
                        rt.expiresAt.isAfter(now) =>
                    dir.users.find(rt.userId).flatMap {
                      case Some(u) => (stillAllowed(app, u), loginAlive(rt.loginId, now)).tupled.flatMap {
                          case (true, true) => json(Json.obj(
                              "active" -> true.asJson,
                              "scope" -> rt.scopes.mkString(" ").asJson,
                              "client_id" -> c.clientId.asJson,
                              "username" -> u.username.asJson,
                              "sub" -> claims.sub(u, c).asJson,
                              "exp" -> rt.expiresAt.getEpochSecond.asJson,
                              "token_type" -> "refresh_token".asJson
                            ))
                          case _ => inactive
                        }
                      case _ => inactive
                    }
                  case _ => inactive
                }
            }
          }
      }
    }

  private def revoke(req: Request[IO])(using Here): IO[Response[IO]] =
    params(req).flatMap { f =>
      clientAuth(req, f).flatMap {
        case Left(e) => oauthErr(e)
        case Right((app, _)) =>
          f.get("token").fold(oauthErr(OAuthError("invalid_request", "token がありません"))) { t =>
            tokens.refresh(Crypto.sha256(t)).flatMap {
              // RFC 7009 2.1: 同じ許可で出したアクセストークンも失効させる
              case Some(rt) if rt.appId == app.id => tokens.revokeFamilyWithAccess(rt)
              case Some(_) => IO.unit
              case None => verifyAccess(t).flatMap(_.filter(_._2.appId.contains(app.id)).traverse_(x =>
                  tokens.revokeAccess(x._2.jti)
                ))
            } *> Ok()
          }
      }
    }

  // ------------------------------------------------------------------ ログアウト

  private def endSession(req: Request[IO])(using Here): IO[Response[IO]] =
    params(req).flatMap { f =>
      for {
        ks <- keys.publicJwks
        // iss は問わない: 署名鍵は全ホスト名で共通なので、署名が通れば sruru のどれかのホスト名が出したもの.
        // アプリが issuer を別のホスト名に切り替えた後も、切り替え前の ID トークンでログアウトしてアプリに戻れるように.
        // sid でログアウトするのは、このブラウザのこのホスト名のログインだけ（下の byHint）
        hint = f.get("id_token_hint").flatMap(t => Jose.verify(t, ks).toOption)
        cid = hint.flatMap(_.hcursor.get[String]("aud").toOption).orElse(f.get("client_id"))
        client <- cid.flatTraverse(apps.byClientId)
        sid =
          hint.flatMap(_.hcursor.get[String]("sid").toOption).flatMap(s => scala.util.Try(UUID.fromString(s)).toOption)
        active <- auth.activeFor(req)
        c <- auth.reqCtx(req)
        // id_token_hint の sid がこのブラウザのログインなら、そのログインをログアウトする
        byHint <- sid.flatTraverse(sessions.login).map(_.flatMap(l =>
          active.filter(_._1.id == l.browserSessionId).map(a => (a._1, l.userId))
        ))
        post = f.get("post_logout_redirect_uri").filter(u => client.exists(c => OidcRoutes.allowedPostLogout(c._2, u)))
        // アプリの画面から移ってきた（Referer のオリジンが、登録したログアウト後の URI と同じ）. 他のサイトのリンクでは Referer が違う
        fromApp = post.exists(p => OidcRoutes.cameFrom(req, p))
        res <-
          if byHint.isEmpty && active.isDefined && req.method == Method.GET && !fromApp then {
            // ヒントでもアプリの画面からでもない GET は確認してから（他のサイトに埋め込まれたリンクだけでログアウトさせない）.
            // 確認は画面（/logout）で出す. 確認のフォームは同じサイトからの POST なので、SameSite=Lax の Cookie が付く.
            // ログアウト後の URI が独自のスキーム（ネイティブアプリ）なら、画面の CSP（form-action）で戻れないので、ここで確認のフォームを返す
            // ログアウト後の URI は、確かめたものだけを渡す（画面の「キャンセル」で移る先になるので）
            val keep =
              (f - "id_token_hint" - "post_logout_redirect_uri" ++ cid.map("client_id" -> _) ++
                post.map("post_logout_redirect_uri" -> _)).toList
            if post.exists(u => OidcRoutes.customScheme(u).isDefined) then
              formPage("/oauth2/logout", keep, Some("ログアウトしますか？"), post)
            else
              gate.redirect(Uri(path = Uri.Path.unsafeFromString("/logout")).withQueryParams(keep.toMap).renderString)
          } else {
            val target = byHint.orElse(active.map(a => (a._1, a._3.id)))
            target.traverse_ {
              (bs, uid) =>
                sessions.removeLogin(bs.id, uid).flatMap(_.traverse_ { lid =>
                  dir.endLogin(uid, lid) *> dir.users.find(uid).flatMap(_.traverse_ { u =>
                    audit.log(
                      c,
                      Some(u),
                      "oidc",
                      "logout",
                      audit.userTarget(u),
                      detail = Json.obj("client" -> cid.asJson)
                    )
                  })
                })
            } *>
              (post match {
                case Some(u) => toClient(u, "query", f.get("state").toList.map("state" -> _))
                case None => gate.redirect("/logged-out")
              })
          }
      } yield res
    }

}

object OidcRoutes {

  /** URI のスキームが http・https 以外（ネイティブアプリのカスタムスキーム）なら、そのスキーム. 登録のときの検査（AdminAppRoutes.validUrl）と同じ形だけ. */
  def customScheme(uri: String): Option[String] =
    Some(uri.takeWhile(_ != ':')).filter(x =>
      uri.startsWith(x + ":") && x.matches("[a-z][a-z0-9+.-]*") && !Set("http", "https")(x)
    )

  private def origin(u: String): Option[String] =
    scala.util.Try(java.net.URI.create(u)).toOption.filter(x =>
      x.getScheme != null && x.getHost != null && x.getUserInfo == null
    )
      .map(x =>
        s"${x.getScheme.toLowerCase}://${x.getHost.toLowerCase}${if x.getPort == -1 then "" else s":${x.getPort}"}"
      )

  /**
   * ログアウト後に戻してよい URI: 登録したもの、または登録したリダイレクト URI と同じオリジンの URL（各サービスの「/」を個別に登録しなくてよいように）.
   * 公開クライアントが登録したループバックの URI は、リダイレクト URI と同じくポートだけの違いを許す（RFC 8252 7.3. パスは完全一致）.
   * 「同じオリジンなら任意のパス」のほうは、ループバックのポートの違いには広げない（ポートが違えば別のオリジン）.
   */
  /**
   * 要求がその URI と同じオリジンの画面から移ってきたか（Referer. 無ければ Origin）. アプリは Referrer-Policy が
   * strict-origin-when-cross-origin（sbirds の既定）なので、オリジンだけの Referer が付く. rel=noreferrer などで付かなければ false.
   */
  def cameFrom(req: Request[IO], uri: String): Boolean = {
    def originOf(v: String) = scala.util.Try(java.net.URI.create(v.trim)).toOption.filter(x =>
      x.getScheme != null && x.getHost != null
    ).map(x =>
      s"${x.getScheme.toLowerCase}://${x.getHost.toLowerCase}${if x.getPort == -1 then "" else ":" + x.getPort}"
    )
    val from =
      req.headers.get(org.typelevel.ci.CIString("Referer")).orElse(req.headers.get(org.typelevel.ci.CIString("Origin")))
        .map(_.head.value).filterNot(_ == "null")
    (from.flatMap(originOf), originOf(uri)) match {
      case (Some(a), Some(b)) => a == b
      case _ => false
    }
  }

  def allowedPostLogout(c: OidcClientConfig, u: String): Boolean =
    RedirectUris.matches(c.postLogoutRedirectUris, u, c.isPublic) ||
      origin(u).exists(o => c.redirectUris.flatMap(origin).contains(o))
}
