package sruru.api

import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import sruru.core.*
import sruru.db.*
import sruru.saml.Saml
import sruru.security.*
import sruru.shared.*

import java.time.Instant
import java.util.UUID

/** 管理 API: アプリケーション（OIDC・SAML の設定・ドメインごと・グループごとの表示・アイコン・クレームの見本・知らせの状態）. */
final class AdminAppRoutes(dir: Directory,
                           apps: AppStore,
                           updates: UserUpdateStore,
                           login: LoginService,
                           claims: Claims,
                           audit: AuditService,
                           icons: SiteIcon,
                           val auth: SessionAuth,
                           cfg: ApiConfig)
  extends RouteSupport {

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "api" / "admin" / "apps" => getAdminApps(req)
    case req @ POST -> Root / "api" / "admin" / "apps" => postAdminApps(req)
    case req @ GET -> Root / "api" / "admin" / "apps" / UuidVar(id) => getAdminApp(req, id)
    case req @ PUT -> Root / "api" / "admin" / "apps" / UuidVar(id) => putAdminApp(req, id)
    case req @ DELETE -> Root / "api" / "admin" / "apps" / UuidVar(id) => deleteAdminApp(req, id)
    case req @ GET -> Root / "api" / "admin" / "apps" / UuidVar(id) / "group-names" => getAdminAppGroupNames(req, id)
    case req @ PUT -> Root / "api" / "admin" / "apps" / UuidVar(id) / "group-names" => putAdminAppGroupNames(req, id)
    case req @ GET -> Root / "api" / "admin" / "apps" / UuidVar(id) / "domain-overrides" =>
      getAdminAppDomainOverrides(req, id)
    case req @ PUT -> Root / "api" / "admin" / "apps" / UuidVar(id) / "domain-overrides" =>
      putAdminAppDomainOverrides(req, id)
    case req @ POST -> Root / "api" / "admin" / "apps" / UuidVar(id) / "secret" => postAdminAppSecret(req, id)
    case req @ POST -> Root / "api" / "admin" / "apps" / UuidVar(id) / "icon" => postAdminAppIcon(req, id)
    case req @ POST -> Root / "api" / "admin" / "apps" / UuidVar(id) / "icon" / "fetch" =>
      postAdminAppIconFetch(req, id)
    case req @ DELETE -> Root / "api" / "admin" / "apps" / UuidVar(id) / "icon" => deleteAdminAppIcon(req, id)
    case req @ POST -> Root / "api" / "admin" / "apps" / UuidVar(id) / "preview" => postAdminAppPreview(req, id)
    case req @ GET -> Root / "api" / "admin" / "apps" / UuidVar(id) / "notify" => getAdminAppNotify(req, id)
    case req @ POST -> Root / "api" / "admin" / "apps" / UuidVar(id) / "notify" / "resume" =>
      postAdminAppNotifyResume(req, id)
    case req @ POST -> Root / "api" / "admin" / "saml" / "parse-metadata" => postAdminSamlParseMetadata(req)
  }

  private def getAdminApps(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ => appDtos.flatMap(Ok(_)))

  private def postAdminApps(req: Request[IO]): IO[Response[IO]] =
    admin(req)(p => body[AppReq](req)(r => ctx(req).flatMap(c => okJson(createApp(p, r, c)))))

  private def getAdminApp(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(_ =>
      apps.find(id).flatMap(_.fold(err(ErrorCode.AppNotFound))(a => appDto(a).flatMap(Ok(_))))
    )

  private def putAdminApp(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p => body[AppReq](req)(r => ctx(req).flatMap(c => okJson(updateApp(p, id, r, c)))))

  private def deleteAdminApp(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      apps.find(id).flatMap(_.fold(err(ErrorCode.AppNotFound))(a =>
        apps.delete(id) *> audited(audit, req, p, "app.delete", audit.appTarget(a)) *> NoContent()
      ))
    )

  private def domainOverridesDto(id: UUID): IO[List[AppDomainOverrideDto]] =
    apps.domainOverrides(id).map(_.map(o =>
      AppDomainOverrideDto(o.domainId, o.host, o.name, o.description, o.logo, o.enabled, o.showInPortal)
    ))

  private def getAdminAppDomainOverrides(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(_ =>
      apps.find(id).flatMap(_.fold(err(ErrorCode.AppNotFound))(_ => domainOverridesDto(id).flatMap(Ok(_))))
    )

  /** ドメインごとの基本設定の上書きを置き換える（何も上書きしない行は外す）. */
  private def putAdminAppDomainOverrides(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      body[AppDomainOverridesReq](req)(r =>
        apps.find(id).flatMap {
          case None => err(ErrorCode.AppNotFound)
          case Some(a) =>
            def text(v: Option[String]) = v.map(_.trim).filter(_.nonEmpty)
            val items = r.items.map(x =>
              AppDomainOverride(
                x.domainId,
                "",
                text(x.name),
                text(x.description),
                text(x.logo),
                x.enabled,
                x.showInPortal
              )
            ).filter(o => List(o.name, o.description, o.logo, o.enabled, o.showInPortal).exists(_.isDefined))
            if (items.exists(_.name.exists(_.length > 100))) err(ErrorCode.AppDisplayNameTooLong)
            else if (items.exists(_.description.exists(_.length > 500)))
              err(ErrorCode.InvalidInput, "説明は 500 文字までにしてください")
            else if (items.exists(_.logo.exists(l => scala.util.Try(UUID.fromString(l)).isFailure)))
              err(ErrorCode.InvalidInput, "ロゴの指定が正しくありません")
            else
              apps.setDomainOverrides(id, items).flatMap {
                case false => err(ErrorCode.DomainNotFound)
                case true =>
                  audited(
                    audit,
                    req,
                    p,
                    "app.domain_overrides.update",
                    audit.appTarget(a),
                    Json.obj("count" -> items.size.asJson)
                  ) *> domainOverridesDto(id).flatMap(Ok(_))
              }
        }
      )
    )

  private def groupNamesDto(id: UUID): IO[List[AppGroupNameDto]] =
    apps.groupNames(id).map(_.map((g, gn, n, l) => AppGroupNameDto(g, gn, n.getOrElse(""), l)))

  private def getAdminAppGroupNames(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(_ => apps.find(id).flatMap(_.fold(err(ErrorCode.AppNotFound))(_ => groupNamesDto(id).flatMap(Ok(_)))))

  /** グループごとの表示名・ロゴを置き換える. */
  private def putAdminAppGroupNames(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      body[AppGroupNamesReq](req)(r =>
        apps.find(id).flatMap {
          case None => err(ErrorCode.AppNotFound)
          case Some(a) =>
            // 名前もロゴもない行は外す
            val items = r.items.map(x => (x.groupId, Option(x.name.trim).filter(_.nonEmpty), x.logo.filter(_.nonEmpty)))
              .filter(x => x._2.isDefined || x._3.isDefined)
            dir.groups.findMany(items.map(_._1)).flatMap { gs =>
              if (items.exists(_._2.exists(_.length > 100))) err(ErrorCode.AppDisplayNameTooLong)
              else if (items.exists(_._3.exists(l => scala.util.Try(UUID.fromString(l)).isFailure)))
                err(ErrorCode.InvalidInput, "ロゴの指定が正しくありません")
              else if (gs.size != items.map(_._1).distinct.size) err(ErrorCode.GroupNotFound)
              else
                apps.setGroupNames(id, items) *>
                  audited(
                    audit,
                    req,
                    p,
                    "app.group_names.update",
                    audit.appTarget(a),
                    Json.obj("count" -> items.size.asJson)
                  ) *>
                  groupNamesDto(id).flatMap(Ok(_))
            }
        }
      )
    )

  private def postAdminAppSecret(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      apps.find(id).flatMap {
        case Some(a) if a.protocol == "oidc" =>
          val s = Crypto.randomToken(32)
          apps.setSecret(id, Some(Crypto.sha256(s))) *>
            audited(audit, req, p, "app.secret.rotate", audit.appTarget(a)) *> Ok(SecretDto(Some(s)))
        case _ => err(ErrorCode.OidcAppNotFound)
      }
    )

  private def postAdminAppIcon(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      Conv.readImage(req, cfg.maxAvatarBytes).flatMap {
        case Left(e) => err(ErrorCode.InvalidInput, e)
        case Right(img) => apps.setIcon(id, Some(img)) *>
            audited(audit, req, p, "app.icon.update", Some(("application", id.toString, ""))) *> NoContent()
      }
    )

  private def postAdminAppIconFetch(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      apps.find(id).flatMap {
        case None => err(ErrorCode.AppNotFound)
        case Some(_) =>
          fetchIcon(id).flatMap {
            case Left(e) => err(ErrorCode.InvalidInput, e)
            case Right(_) => audited(audit, req, p, "app.icon.fetch", Some(("application", id.toString, ""))) *>
                apps.find(id).flatMap(_.traverse(appDto)).flatMap(d => Ok(d))
          }
      }
    )

  private def deleteAdminAppIcon(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(_ => apps.setIcon(id, None) *> NoContent())

  private def postAdminAppPreview(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(_ =>
      body[PreviewReq](req)(r =>
        (apps.find(id), dir.users.find(r.userId)).tupled.flatMap {
          case (Some(a), Some(u)) => preview(a, u).flatMap(Ok(_))
          case _ => err(ErrorCode.AppOrUserNotFound)
        }
      )
    )

  /** 利用者の情報の変更の知らせの状態（続けて失敗して止めているか・送信待ちの件数）. */
  private def getAdminAppNotify(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(_ =>
      apps.find(id).flatMap(_.fold(err(ErrorCode.AppNotFound))(_ => notifyStatus(id).flatMap(Ok(_))))
    )

  /** 止めている知らせをすぐ再開する（送り直しの上限に達して止まっている分も、すぐ送り直す）. */
  private def postAdminAppNotifyResume(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      apps.find(id).flatMap(_.fold(err(ErrorCode.AppNotFound))(a =>
        updates.resume(id) *> audited(audit, req, p, "app.notify.resume", audit.appTarget(a)) *>
          notifyStatus(id).flatMap(Ok(_))
      ))
    )

  private def notifyStatus(id: UUID): IO[AppNotifyStatusDto] =
    updates.health(id).map(h => AppNotifyStatusDto(h.failures, h.pausedUntil, h.lastError, h.lastFailureAt, h.pending))

  private def postAdminSamlParseMetadata(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ =>
      req.bodyText.compile.string.flatMap(xml =>
        Saml.parseSpMetadata(xml) match {
          case Left(e) => err(ErrorCode.InvalidInput, e)
          case Right(m) =>
            Ok(SamlDto(
              entityId = m.entityId,
              acsUrl = m.acsUrl.getOrElse(""),
              acsBinding = m.acsBinding.getOrElse("post"),
              sloUrl = m.sloUrl,
              spCertificate = m.certificatePem
            ))
        }
      )
    )

  private def appDto(a: Application): IO[AppDto] =
    (apps.oidc(a.id), apps.saml(a.id), apps.mappings(a.id), apps.accessGroups(a.id), login.appBrief).mapN(appDto(a))

  /** 一覧（アプリごとに読まず、表ごとに1回で読む）. */
  private def appDtos: IO[List[AppDto]] =
    (apps.all, apps.allOidc, apps.allSaml, apps.allMappings, apps.allAccessGroups, login.appBrief).mapN {
      (as, os, ss, ms, gs, brief) =>
        val oidc = os.map(o => o.appId -> o).toMap
        val saml = ss.map(s => s.appId -> s).toMap
        as.map(a => appDto(a)(oidc.get(a.id), saml.get(a.id), ms.getOrElse(a.id, Nil), gs.getOrElse(a.id, Nil), brief))
    }

  private def appDto(a: Application)(o: Option[OidcClientConfig],
                                     s: Option[SamlConfig],
                                     ms: List[AttrMapping],
                                     gs: List[UUID],
                                     appBrief: Application => AppBriefDto): AppDto =
    AppDto(
      a.id,
      a.slug,
      a.name,
      a.description,
      a.protocol,
      a.enabled,
      a.launchUrl,
      a.showInPortal,
      appBrief(a).iconUrl,
      a.requireMfa,
      a.ipAllow,
      a.restrictAccess,
      gs,
      ms.map(m => MappingDto(m.name, m.expression, m.scope, m.friendlyName, m.multi)),
      o.map(c =>
        OidcDto(
          c.clientId,
          !c.isPublic,
          c.redirectUris,
          c.postLogoutRedirectUris,
          c.grantTypes,
          c.scopes,
          c.consent,
          c.subMode,
          c.signingAlg,
          c.accessTokenTtl,
          c.idTokenTtl,
          c.refreshTokenTtl,
          c.includeGroups,
          c.backchannelLogoutUri,
          c.includeAppNames,
          c.magicLinks,
          c.userUpdateUri
        )
      ),
      s.map(x =>
        SamlDto(
          x.entityId,
          x.acsUrl,
          x.acsBinding,
          x.sloUrl,
          x.nameIdFormat,
          x.nameIdExpr,
          x.signResponse,
          x.signAssertion,
          x.spCertificate,
          x.wantSignedRequests,
          x.sessionTtl
        )
      ),
      Some(a.createdAt),
      a.mcpResource,
      a.avatarSync,
      a.directoryUsers,
      a.directoryGroups
    )

  /** http・https の URL. */
  private def webUrl(s: String): Boolean =
    scala.util.Try(new java.net.URI(s)).toOption.exists(u =>
      Set("http", "https").contains(Option(u.getScheme).getOrElse("")) && u.getHost != null && u.getUserInfo == null
    )

  /** OIDC のリダイレクト URI（ネイティブアプリのカスタムスキームも許す. 危険なスキームは除く）. */
  private def validUrl(s: String): Boolean =
    webUrl(s) ||
      s.matches("^[a-z][a-z0-9+.-]*:/.+") &&
      !Set("javascript", "data", "vbscript", "file", "blob").contains(s.takeWhile(_ != ':'))

  private def validateApp(r: AppReq): Either[String, Unit] =
    for {
      _ <- Either.cond(r.slug.matches("^[a-z0-9][a-z0-9-]{0,62}$"), (), "スラッグは英小文字・数字・ハイフンにしてください")
      _ <- Either.cond(r.name.trim.nonEmpty, (), "名前を入力してください")
      _ <- Either.cond(Set("oidc", "saml").contains(r.protocol), (), "プロトコルは oidc か saml です")
      _ <- IpRules.parseAll(r.ipAllow)
      _ <- r.launchUrl.filter(_.nonEmpty).traverse_(u => Either.cond(webUrl(u), (), s"起動の URL が不正です: $u"))
      _ <- r.mcpResource.filter(_.trim.nonEmpty).traverse_(u =>
        McpResource.normalize(u).toRight(s"MCP のリソースの URL は、クエリの無い https の URL にしてください: $u").void
      )
      _ <- r.mappings.traverse_(m =>
        Either.cond(m.name.trim.nonEmpty, (), "属性の名前を入力してください") *>
          Expr.validate(m.expression).left.map(e => s"「${m.name}」の式: $e")
      )
      _ <- r.oidc.filter(_ => r.protocol == "oidc").traverse_ { o =>
        for {
          _ <- o.redirectUris.find(u => !validUrl(u)).map(u => s"リダイレクト URI が不正です: $u").toLeft(())
          _ <- o.postLogoutRedirectUris.find(u => !validUrl(u)).map(u => s"ログアウト後の URI が不正です: $u").toLeft(())
          _ <- Either.cond(
            o.grantTypes.forall(OAuthGrants.all.contains),
            (),
            "不明なグラントです"
          )
          _ <- Either.cond(
            !o.grantTypes.contains("authorization_code") || o.redirectUris.nonEmpty,
            (),
            "リダイレクト URI を1つ以上登録してください"
          )
          _ <- Either.cond(
            Jose.SigningAlgs.contains(o.signingAlg),
            (),
            s"署名のアルゴリズムは ${Jose.SigningAlgs.mkString("・")} のどれかです"
          )
          _ <- Either.cond(
            o.accessTokenTtl >= 60 && o.idTokenTtl >= 60 && o.refreshTokenTtl >= 60,
            (),
            "有効期間は60秒以上にしてください"
          )
          _ <-
            o.backchannelLogoutUri.filter(_.nonEmpty).traverse_(u => Either.cond(webUrl(u), (), "バックチャネルの URI が不正です"))
          _ <- o.userUpdateUri.filter(_.nonEmpty).traverse_(u =>
            Either.cond(webUrl(u), (), "利用者の情報の変更を知らせる URI が不正です")
          )
        } yield ()
      }
      _ <- Either.cond(r.protocol != "oidc" || r.oidc.isDefined, (), "OIDC の設定がありません")
      _ <- r.saml.filter(_ => r.protocol == "saml").traverse_ { s =>
        for {
          _ <- Either.cond(s.entityId.trim.nonEmpty, (), "エンティティ ID を入力してください")
          _ <- Either.cond(webUrl(s.acsUrl), (), "ACS の URL が不正です")
          _ <- s.sloUrl.filter(_.nonEmpty).traverse_(u => Either.cond(webUrl(u), (), "SLO の URL が不正です"))
          _ <- Either.cond(s.signResponse || s.signAssertion, (), "応答かアサーションの少なくとも一方は署名してください")
          _ <- Expr.validate(s.nameIdExpr).left.map(e => s"NameID の式: $e")
          _ <- s.spCertificate.filter(_.trim.nonEmpty).traverse_(p => Jose.parseCerts(p))
        } yield ()
      }
      _ <- Either.cond(r.protocol != "saml" || r.saml.isDefined, (), "SAML の設定がありません")
    } yield ()

  private def application(id: UUID, r: AppReq, now: Instant): Application =
    Application(
      id,
      r.slug,
      r.name.trim,
      r.description,
      r.protocol,
      r.enabled,
      r.launchUrl.filter(_.nonEmpty),
      r.showInPortal,
      None,
      r.requireMfa,
      r.ipAllow.map(_.trim).filter(_.nonEmpty),
      r.restrictAccess,
      now,
      now,
      mcpResource = r.mcpResource.flatMap(McpResource.normalize),
      avatarSync = r.avatarSync,
      directoryUsers = r.directoryUsers,
      directoryGroups = r.directoryGroups
    )

  private def oidcCfg(id: UUID, o: OidcDto, slug: String, secret: Option[Array[Byte]]): OidcClientConfig =
    OidcClientConfig(
      id,
      o.clientId.trim.some.filter(_.nonEmpty).getOrElse(slug),
      secret,
      o.redirectUris.map(_.trim).filter(_.nonEmpty),
      o.postLogoutRedirectUris.map(_.trim).filter(_.nonEmpty),
      o.grantTypes,
      o.scopes,
      o.consent,
      o.subMode,
      o.signingAlg,
      o.accessTokenTtl,
      o.idTokenTtl,
      o.refreshTokenTtl,
      o.includeGroups,
      o.backchannelLogoutUri.filter(_.nonEmpty),
      o.includeAppNames,
      // 公開クライアントには許さない（シークレットがなく、誰でも発行を求められてしまう）
      o.magicLinks && o.confidential,
      o.userUpdateUri.map(_.trim).filter(_.nonEmpty)
    )

  private def samlCfg(id: UUID, s: SamlDto): SamlConfig =
    SamlConfig(
      id,
      s.entityId.trim,
      s.acsUrl.trim,
      s.acsBinding,
      s.sloUrl.filter(_.nonEmpty),
      s.nameIdFormat,
      s.nameIdExpr,
      s.signResponse,
      s.signAssertion,
      s.spCertificate.filter(_.trim.nonEmpty),
      s.wantSignedRequests,
      s.sessionTtl
    )

  private def mappingsOf(id: UUID, r: AppReq): List[AttrMapping] =
    r.mappings.map(m =>
      AttrMapping(
        UUID.randomUUID(),
        id,
        m.name.trim,
        m.expression,
        m.scope.filter(_.nonEmpty),
        m.friendlyName.filter(_.nonEmpty),
        m.multi,
        0
      )
    )

  private def createApp(p: Principal, r: AppReq, c: ReqCtx): Res[AppCreatedDto] =
    validateApp(r) match {
      case Left(e) => Res.fail(ErrorCode.InvalidInput, e)
      case Right(_) =>
        Time.now.flatMap { now =>
          val id = UUID.randomUUID()
          val secret = r.oidc.filter(o => r.protocol == "oidc" && o.confidential).map(_ => Crypto.randomToken(32))
          apps.create(
            application(id, r, now),
            r.oidc.filter(_ => r.protocol == "oidc").map(o => oidcCfg(id, o, r.slug, secret.map(Crypto.sha256))),
            r.saml.filter(_ => r.protocol == "saml").map(samlCfg(id, _))
          ).flatMap {
            case Left(e) => Res.fail(e)
            case Right(a) =>
              apps.setMappings(id, mappingsOf(id, r)) *> apps.setAccessGroups(id, r.accessGroups) *>
                audit.byPrincipal(c, p, "app.create", audit.appTarget(a)) *>
                // 既定のアイコン: サイトのアイコン（取れなければ何もしない. 作成は成功のまま）
                fetchIcon(id).void *> appDto(a).map(d => Right(AppCreatedDto(d, secret)))
          }
        }
    }

  /** アイコンを取りに行くサイト: 起動の URL、なければ OIDC のリダイレクト URI・SAML の ACS（https のもの）. */
  private def siteOf(id: UUID): IO[Option[String]] =
    (apps.find(id), apps.oidc(id), apps.saml(id)).mapN {
      (a, o, s) =>
        (a.flatMap(_.launchUrl).toList ++ o.toList.flatMap(_.redirectUris) ++ s.map(_.acsUrl).toList)
          .find(u => Uri.fromString(u).toOption.exists(SiteIcon.allowed))
    }

  /** サイトのアイコンを取ってアプリのアイコンにする. */
  private def fetchIcon(id: UUID): IO[Either[String, Unit]] =
    siteOf(id).flatMap {
      case None => IO.pure(Left("アイコンを取りに行ける URL（https の起動の URL・リダイレクト URI・ACS）がありません"))
      case Some(site) => icons.fetch(site).flatMap(_.traverse(img => apps.setIcon(id, Some(img))))
    }

  private def updateApp(p: Principal, id: UUID, r: AppReq, c: ReqCtx): Res[AppDto] =
    apps.find(id).flatMap {
      case None => Res.fail(ErrorCode.AppNotFound)
      case Some(a) =>
        validateApp(r.copy(protocol = a.protocol)) match {
          case Left(e) => Res.fail(ErrorCode.InvalidInput, e)
          case Right(_) =>
            val next = application(id, r.copy(protocol = a.protocol), a.createdAt)
            apps.save(next.copy(iconUpdatedAt = a.iconUpdatedAt)).flatMap {
              case Left(e) => Res.fail(e)
              case Right(saved) =>
                val proto: Res[Unit] = a.protocol match {
                  case "oidc" =>
                    apps.oidc(id).flatMap(prev =>
                      r.oidc.fold(Res.ok(())) { o =>
                        val secret = prev.flatMap(_.secretHash)
                        apps.saveOidc(oidcCfg(id, o, r.slug, secret)).flatMap {
                          // 公開・機密の切り替え
                          case Right(_) if !o.confidential && secret.isDefined => apps.setSecret(id, None).as(Right(()))
                          case other => IO.pure(other)
                        }
                      }
                    )
                  case _ => r.saml.fold(Res.ok(()))(s => apps.saveSaml(samlCfg(id, s)))
                }
                proto.flatMap {
                  case Left(e) => Res.fail(e)
                  case Right(_) =>
                    apps.setMappings(id, mappingsOf(id, r)) *> apps.setAccessGroups(id, r.accessGroups) *>
                      audit.byPrincipal(c, p, "app.update", audit.appTarget(saved)) *> appDto(saved).map(Right(_))
                }
            }
        }
    }

  /** このユーザーに渡すクレーム・属性の見本. */
  private def preview(a: Application, u: User): IO[Json] =
    dir.membership(u).flatMap { m =>
      a.protocol match {
        case "oidc" =>
          apps.oidc(a.id).flatMap(_.fold(IO.pure(Json.obj()))(c => claims.build(u, m, a, c, c.scopes.toSet)))
        case _ =>
          (apps.saml(a.id), apps.mappings(a.id), dir.picture(u)).flatMapN {
            (s, ms, pic) =>
              val ctx = Context.of(Context.user(u, m, pic), Some(a))
              IO.pure(Json.obj(
                "nameId" -> s.map(x => Expr.render(Expr.eval(x.nameIdExpr, ctx))).asJson,
                "attributes" -> SamlMapping.attributes(ms, ctx).map(x =>
                  Json.obj("name" -> x.name.asJson, "values" -> x.values.asJson)
                ).asJson
              ))
          }
      }
    }
}
