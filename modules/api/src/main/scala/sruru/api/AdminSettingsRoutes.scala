package sruru.api

import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import sruru.core.*
import sruru.db.*
import sruru.security.*
import sruru.shared.*

import java.util.UUID

/** 管理 API: 全体の設定（概要・IdP の情報・属性の定義・ポリシー・ロゴ・API トークンの一覧・署名鍵）. */
final class AdminSettingsRoutes(dir: Directory,
                                factors: FactorStore,
                                tokens: TokenStore,
                                apps: AppStore,
                                auditStore: AuditStore,
                                keys: KeyService,
                                policies: PolicyService,
                                audit: AuditService,
                                settings: SettingsStore,
                                val auth: SessionAuth,
                                cfg: ApiConfig)
  extends RouteSupport {

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "api" / "admin" / "dashboard" => getAdminDashboard(req)
    case req @ GET -> Root / "api" / "admin" / "idp-info" => getAdminIdpInfo(req)
    case req @ GET -> Root / "api" / "admin" / "attributes" => getAdminAttributes(req)
    case req @ PUT -> Root / "api" / "admin" / "attributes" / key => putAdminAttribute(req, key)
    case req @ DELETE -> Root / "api" / "admin" / "attributes" / key => deleteAdminAttribute(req, key)
    case req @ GET -> Root / "api" / "admin" / "policies" => getAdminPolicies(req)
    case req @ PUT -> Root / "api" / "admin" / "policies" => putAdminPolicies(req)
    case req @ POST -> Root / "api" / "admin" / "logos" => postAdminLogos(req)
    case req @ GET -> Root / "api" / "admin" / "tokens" => getAdminTokens(req)
    case req @ DELETE -> Root / "api" / "admin" / "tokens" / UuidVar(id) => deleteAdminToken(req, id)
    case req @ GET -> Root / "api" / "admin" / "keys" => getAdminKeys(req)
    case req @ POST -> Root / "api" / "admin" / "keys" / "rotate" => postAdminKeysRotate(req)
    case req @ DELETE -> Root / "api" / "admin" / "keys" / kid => deleteAdminKey(req, kid)
  }

  private def getAdminDashboard(req: Request[IO]): IO[Response[IO]] =
    admin(req) { _ =>
      for {
        now <- Time.now
        (users, disabled, locked) <- dir.users.counts(now)
        gs <- dir.groups.all
        as <- apps.all
        today = now.minusSeconds(86400)
        ok <- auditStore.countSince("login.success", today, true)
        ng <- auditStore.countSince("login.failure", today, false)
        mfa <- factors.totpUserCount
        recent <- auditStore.search(AuditQuery(success = Some(false), limit = 10))
        res <- Ok(DashboardDto(
          users,
          disabled,
          locked,
          gs.size,
          as.size,
          ok,
          ng,
          mfa,
          recent._1.map(AdminAuditRoutes.auditDto)
        ))
      } yield res
    }

  private def getAdminIdpInfo(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ => idpInfo.flatMap(Ok(_)))

  private def getAdminAttributes(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ => dir.users.attributeDefs.flatMap(ds => Ok(ds.map(Conv.attrDef))))

  private def putAdminAttribute(req: Request[IO], key: String): IO[Response[IO]] =
    admin(req)(p =>
      body[AttributeDefDto](req) { d =>
        if !key.matches("^[a-zA-Z_][a-zA-Z0-9_]{0,63}$") then err(ErrorCode.AttributeKeyInvalid)
        else if !AttrKinds.all.exists(_._1 == d.kind) then err(ErrorCode.AttributeTypeInvalid)
        else
          dir.users.putAttributeDef(AttributeDef(
            key,
            d.label.trim.some.filter(_.nonEmpty).getOrElse(key),
            d.kind,
            d.description,
            d.userEditable,
            d.required,
            d.scimPath.filter(_.nonEmpty),
            d.sort
          )) *> audited(audit, req, p, "attribute.define", Some(("attribute", key, d.label))) *> NoContent()
      }
    )

  private def deleteAdminAttribute(req: Request[IO], key: String): IO[Response[IO]] =
    admin(req)(p =>
      dir.users.deleteAttributeDef(key) *> audited(audit, req, p, "attribute.delete", Some(("attribute", key, ""))) *>
        NoContent()
    )

  private def getAdminPolicies(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ => policies.global.flatMap(Ok(_)))

  private def putAdminPolicies(req: Request[IO]): IO[Response[IO]] =
    admin(req)(p =>
      body[PoliciesDto](req) { np =>
        val checks = List(
          IpRules.parseAll(np.ip.allow),
          IpRules.parseAll(np.ip.deny),
          IpRules.parseAll(np.ip.adminAllow),
          IpRules.parseAll(np.ip.trustedProxies)
        ).collectFirst { case Left(e) => e }
          .orElse(Option.when(!IpRules.validHeaderName(np.ip.clientIpHeader))(
            s"利用者のアドレスのヘッダー名に使えない文字があります: ${np.ip.clientIpHeader}"
          ))
          .orElse(Option.when(
            np.branding.logo.exists(l => scala.util.Try(UUID.fromString(l)).isFailure)
          )("ロゴの指定が正しくありません"))
          .orElse(Option.when(np.password.minLength < 4)("パスワードの最小の長さは4以上にしてください"))
          .orElse(Option.when(np.audit.retentionDays != 0 && np.audit.retentionDays < 30)(
            "監査ログの保存期間は30日以上（または 0 で消さない）にしてください"
          ))
          .orElse(Option.when(!Set("off", "optional", "required").contains(np.mfa.mode))("多要素認証のモードが正しくありません"))
          .orElse(Option.when(np.session.lifetimeHours < 1)("ログインの有効期間は1時間以上にしてください"))
          .orElse(Option.when(!MfaPolicy.validRememberDays(np.mfa.rememberDays))(MfaPolicy.RememberDaysError))
        checks match {
          case Some(e) => err(ErrorCode.InvalidInput, e)
          case None =>
            ctx(req).flatMap { c =>
              // 自分を締め出す管理画面の IP 制限は受け付けない
              if np.ip.adminAllow.nonEmpty && !IpRules.matches(c.ip, np.ip.adminAllow) then
                err(ErrorCode.AdminIpLockout, s"いまの IP アドレス（${c.ip}）が管理画面の許可に含まれていません")
              else
                // allowAlso はユーザーに効くポリシーを計算したときだけのもの（全体には保存しない）
                policies.global.flatMap(old =>
                  policies.put(np.copy(ip = np.ip.copy(allowAlso = Nil))) *>
                    audit.byPrincipal(
                      c,
                      p,
                      "policies.update",
                      detail = Json.obj("before" -> old.asJson, "after" -> np.asJson)
                    )
                ) *> NoContent()
            }
        }
      }
    )

  private def postAdminLogos(req: Request[IO]): IO[Response[IO]] =
    admin(req)(p =>
      Conv.readImage(req, Conv.MaxLogoBytes, allowSvg = true).flatMap {
        case Left(e) => err(ErrorCode.InvalidInput, e)
        case Right((bytes, ct)) =>
          settings.addLogo(bytes, ct).flatMap(id =>
            audited(audit, req, p, "branding.logo.upload", Some(("logo", id.toString, ""))) *>
              Ok(Json.obj("id" -> id.toString.asJson, "url" -> Branding.logoUrl(Some(id.toString)).asJson))
          )
      }
    )

  private def getAdminTokens(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ =>
      (factors.allTokens, policies.get).flatMapN((ts, p) =>
        dir.users.findMany(ts.map(_.userId).distinct).flatMap(us =>
          Ok(ts.map(t => Conv.token(t, us.find(_.id == t.userId).map(dir.brief(_, p)))))
        )
      )
    )

  private def deleteAdminToken(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      factors.deleteToken(id, None) *> audited(audit, req, p, "token.delete", Some(("token", id.toString, ""))) *>
        NoContent()
    )

  private def getAdminKeys(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ =>
      tokens.keys.flatMap(ks => Ok(ks.map(k => KeyDto(k.kid, k.alg, k.active, k.createdAt, k.retiredAt))))
    )

  private def postAdminKeysRotate(req: Request[IO]): IO[Response[IO]] =
    admin(req) { p =>
      val alg = param(req, "alg").filter(Jose.SigningAlgs.contains).getOrElse("RS256")
      keys.rotate(alg).flatMap(k =>
        audited(audit, req, p, "key.rotate", Some(("key", k.kid, alg))) *>
          Ok(KeyDto(k.kid, k.alg, k.active, k.createdAt, k.retiredAt))
      )
    }

  private def deleteAdminKey(req: Request[IO], kid: String): IO[Response[IO]] =
    admin(req)(p =>
      keys.retire(kid).flatMap(ok =>
        if ok then audited(audit, req, p, "key.retire", Some(("key", kid, ""))) *> NoContent()
        else err(ErrorCode.SigningKeyInUse)
      )
    )

  /** 各サービスに設定する URL（いま開いているホスト名のもの. issuer・エンティティ ID はホスト名ごと）. */
  def idpInfo: IO[IdpInfoDto] =
    (keys.saml, cfg.url).mapN { (k, base) =>
      IdpInfoDto(
        base,
        s"$base/.well-known/openid-configuration",
        s"$base/oauth2/jwks",
        s"$base/oauth2/authorize",
        s"$base/oauth2/token",
        s"$base/oauth2/userinfo",
        s"$base/oauth2/logout",
        s"$base/saml/metadata",
        s"$base/saml/metadata",
        s"$base/saml/sso",
        s"$base/saml/slo",
        k.cert.map(Jose.certPem).getOrElse(""),
        s"$base/scim/v2",
        s"$base/mcp"
      )
    }
}
