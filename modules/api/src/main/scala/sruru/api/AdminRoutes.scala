package sruru.api

import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.http4s.headers.`Content-Type`
import sruru.core.*
import sruru.db.*
import sruru.saml.Saml
import sruru.security.*
import sbirds.auth.SecretBox
import sbirds.shared.Csv
import sruru.shared.*

import java.time.Instant
import java.util.UUID

/** 管理 API（システム管理者のみ）. */
final class AdminRoutes(dir: Directory,
                        factors: FactorStore,
                        sessions: SessionStore,
                        tokens: TokenStore,
                        apps: AppStore,
                        fedStore: FederationStore,
                        fed: FederationService,
                        auditStore: AuditStore,
                        keys: KeyService,
                        me: MeRoutes,
                        login: LoginService,
                        claims: Claims,
                        policies: PolicyService,
                        audit: AuditService,
                        box: SecretBox,
                        settings: SettingsStore,
                        icons: SiteIcon,
                        domains: Domains,
                        val auth: SessionAuth,
                        cfg: ApiConfig)
  extends RouteSupport {

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "api" / "admin" / "dashboard" => getAdminDashboard(req)
    case req @ GET -> Root / "api" / "admin" / "idp-info" => getAdminIdpInfo(req)
    case req @ GET -> Root / "api" / "admin" / "users" => getAdminUsers(req)
    case req @ POST -> Root / "api" / "admin" / "users" => postAdminUsers(req)
    case req @ POST -> Root / "api" / "admin" / "users" / "import" => postAdminUsersImport(req)
    case req @ GET -> Root / "api" / "admin" / "users" / UuidVar(id) => getAdminUser(req, id)
    case req @ PUT -> Root / "api" / "admin" / "users" / UuidVar(id) => putAdminUser(req, id)
    case req @ DELETE -> Root / "api" / "admin" / "users" / UuidVar(id) => deleteAdminUser(req, id)
    case req @ POST -> Root / "api" / "admin" / "users" / UuidVar(id) / "password" => postAdminUserPassword(req, id)
    case req @ POST -> Root / "api" / "admin" / "users" / UuidVar(id) / "unlock" => postAdminUserUnlock(req, id)
    case req @ POST -> Root / "api" / "admin" / "users" / UuidVar(id) / "reset-mfa" => postAdminUserResetMfa(req, id)
    case req @ POST -> Root / "api" / "admin" / "users" / UuidVar(id) / "logout" => postAdminUserLogout(req, id)
    case req @ DELETE -> Root / "api" / "admin" / "users" / UuidVar(id) / "sessions" / UuidVar(sid) =>
      deleteAdminUserSession(req, id, sid)
    case req @ DELETE -> Root / "api" / "admin" / "users" / UuidVar(id) / "consents" / UuidVar(appId) =>
      deleteAdminUserConsent(req, id, appId)
    case req @ POST -> Root / "api" / "admin" / "users" / UuidVar(id) / "avatar" => postAdminUserAvatar(req, id)
    case req @ DELETE -> Root / "api" / "admin" / "users" / UuidVar(id) / "avatar" => deleteAdminUserAvatar(req, id)
    case req @ POST -> Root / "api" / "admin" / "users" / UuidVar(id) / "certs" => postAdminUserCerts(req, id)
    case req @ DELETE -> Root / "api" / "admin" / "users" / UuidVar(id) / "certs" / UuidVar(cid) =>
      deleteAdminUserCert(req, id, cid)
    case req @ POST -> Root / "api" / "admin" / "users" / UuidVar(id) / "tokens" => postAdminUserTokens(req, id)
    case req @ GET -> Root / "api" / "admin" / "groups" => getAdminGroups(req)
    case req @ POST -> Root / "api" / "admin" / "groups" => postAdminGroups(req)
    case req @ GET -> Root / "api" / "admin" / "groups" / UuidVar(id) => getAdminGroup(req, id)
    case req @ PUT -> Root / "api" / "admin" / "groups" / UuidVar(id) => putAdminGroup(req, id)
    case req @ DELETE -> Root / "api" / "admin" / "groups" / UuidVar(id) => deleteAdminGroup(req, id)
    case req @ GET -> Root / "api" / "admin" / "groups" / UuidVar(id) / "members" => getAdminGroupMembers(req, id)
    case req @ GET -> Root / "api" / "admin" / "groups" / UuidVar(id) / "policy-editors" =>
      getAdminGroupPolicyEditors(req, id)
    case req @ PUT -> Root / "api" / "admin" / "groups" / UuidVar(id) / "policy-editors" =>
      putAdminGroupPolicyEditors(req, id)
    case req @ PUT -> Root / "api" / "admin" / "groups" / UuidVar(id) / "members" => putAdminGroupMembers(req, id)
    case req @ POST -> Root / "api" / "admin" / "groups" / UuidVar(id) / "members" => postAdminGroupMembers(req, id)
    case req @ DELETE -> Root / "api" / "admin" / "groups" / UuidVar(id) / "members" / UuidVar(uid) =>
      deleteAdminGroupMember(req, id, uid)
    case req @ GET -> Root / "api" / "admin" / "attributes" => getAdminAttributes(req)
    case req @ PUT -> Root / "api" / "admin" / "attributes" / key => putAdminAttribute(req, key)
    case req @ DELETE -> Root / "api" / "admin" / "attributes" / key => deleteAdminAttribute(req, key)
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
    case req @ POST -> Root / "api" / "admin" / "saml" / "parse-metadata" => postAdminSamlParseMetadata(req)
    case req @ POST -> Root / "api" / "admin" / "expr" / "test" => postAdminExprTest(req)
    case req @ GET -> Root / "api" / "admin" / "policies" => getAdminPolicies(req)
    case req @ PUT -> Root / "api" / "admin" / "policies" => putAdminPolicies(req)
    case req @ POST -> Root / "api" / "admin" / "logos" => postAdminLogos(req)
    case req @ GET -> Root / "api" / "admin" / "federation" => getAdminFederation(req)
    case req @ POST -> Root / "api" / "admin" / "federation" => postAdminFederation(req)
    case req @ PUT -> Root / "api" / "admin" / "federation" / UuidVar(id) => putAdminFederation(req, id)
    case req @ DELETE -> Root / "api" / "admin" / "federation" / UuidVar(id) => deleteAdminFederation(req, id)
    case req @ POST -> Root / "api" / "admin" / "federation" / UuidVar(id) / "sync" => postAdminFederationSync(req, id)
    case req @ GET -> Root / "api" / "admin" / "cert-authorities" => getAdminCertAuthorities(req)
    case req @ POST -> Root / "api" / "admin" / "cert-authorities" => postAdminCertAuthorities(req)
    case req @ DELETE -> Root / "api" / "admin" / "cert-authorities" / UuidVar(id) => deleteAdminCertAuthority(req, id)
    case req @ GET -> Root / "api" / "admin" / "tokens" => getAdminTokens(req)
    case req @ DELETE -> Root / "api" / "admin" / "tokens" / UuidVar(id) => deleteAdminToken(req, id)
    case req @ GET -> Root / "api" / "admin" / "keys" => getAdminKeys(req)
    case req @ POST -> Root / "api" / "admin" / "keys" / "rotate" => postAdminKeysRotate(req)
    case req @ DELETE -> Root / "api" / "admin" / "keys" / kid => deleteAdminKey(req, kid)
    case req @ GET -> Root / "api" / "admin" / "audit" => getAdminAudit(req)
    case req @ GET -> Root / "api" / "admin" / "audit.csv" => getAdminAuditCsv(req)
    case req @ POST -> Root / "api" / "admin" / "audit" / "verify" => postAdminAuditVerify(req)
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
          recent._1.map(auditDto)
        ))
      } yield res
    }

  private def getAdminIdpInfo(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ => idpInfo.flatMap(Ok(_)))

  private def getAdminUsers(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ => listUsers(req).flatMap(Ok(_)))

  private def postAdminUsers(req: Request[IO]): IO[Response[IO]] =
    admin(req)(p => body[UserReq](req)(r => ctx(req).flatMap(c => okJson(createUser(p, r, c)))))

  private def getAdminUser(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(_ => withUser(id)(u => userDetail(u).flatMap(Ok(_))))

  private def putAdminUser(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p => body[UserReq](req)(r => ctx(req).flatMap(c => okJson(updateUser(p, id, r, c)))))

  private def deleteAdminUser(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req) { p =>
      if id == p.id then err(ErrorCode.SelfDeleteForbidden)
      else
        withUser(id)(u =>
          revokeAll(u) *> dir.users.delete(id) *> audited(audit, req, p, "user.delete", audit.userTarget(u)) *>
            NoContent()
        )
    }

  private def postAdminUserPassword(req: Request[IO], id: UUID): IO[Response[IO]] =
    adminWebOn(req, id)(p =>
      body[SetPasswordReq](req) { r =>
        withUser(id) { u =>
          if r.sendResetMail then
            ctx(req).flatMap(c => login.forgot(c, ForgotReq(u.username), byAdmin = true)) *>
              audited(audit, req, p, "user.password.reset_mail", audit.userTarget(u)) *>
              Ok(GeneratedPasswordDto(None))
          else if r.sendInvite && (u.email.isEmpty || u.isService) then
            err(ErrorCode.InvalidInput, "メールアドレスのない利用者・サービスアカウントには、案内を送れません")
          else
            withSite(r.domain) { site =>
              val generated = r.password.forall(_.isEmpty)
              val pw = r.password.filter(_.nonEmpty).getOrElse(dir.randomPassword)
              dir.setPassword(u, pw, r.mustChange, None).flatMap {
                case Left(e) => err(ErrorCode.InvalidInput, e)
                case Right(_) =>
                  dir.users.unlock(u.id) *> audited(audit, req, p, "user.password.set", audit.userTarget(u)) *>
                    IO.whenA(r.sendInvite)(
                      Site.within(site)(login.sendInvite(u, pw, r.mustChange)) *>
                        audited(audit, req, p, "user.invite", audit.userTarget(u))
                    ) *>
                    // 案内を送ったら、生成したパスワードは返さない（知るのは本人だけにする）
                    Ok(GeneratedPasswordDto(Option.when(generated && !r.sendInvite)(pw)))
              }
            }
        }
      }
    )

  private def postAdminUsersImport(req: Request[IO]): IO[Response[IO]] =
    adminWeb(req)(p =>
      body[UserImportReq](req)(r =>
        withSite(r.domain)(site =>
          (dir.users.attributeDefs, dir.groups.all, ctx(req)).flatMapN { (defs, gs, c) =>
            UserImport.parse(r.csv, defs) match {
              case Left(e) => err(ErrorCode.InvalidInput, e)
              case Right(rows) =>
                // ファイルの中で同じユーザー名が2回出たら、どちらも誤りにする
                val dup =
                  rows.groupBy(_.req.username.trim.toLowerCase).collect { case (k, xs) if xs.size > 1 => k }.toSet
                rows.traverse(row => importRow(p, r, c, defs, gs, dup, site, row)).flatMap { out =>
                  IO.unlessA(r.dryRun)(audited(
                    audit,
                    req,
                    p,
                    "user.import",
                    detail = Json.obj(
                      "created" -> out.count(_.userId.isDefined).asJson,
                      "failed" -> out.count(_.error.nonEmpty).asJson,
                      "invite" -> r.sendInvite.asJson
                    )
                  )) *> Ok(UserImportDto(out, !r.dryRun))
                }
            }
          }
        )
      )
    )

  /** 一括登録の1行. 確かめてから（dryRun でなければ）作り、パスワードを決め、案内を送る. 誤りは行の結果に書く（ほかの行は続ける）. */
  private def importRow(p: Principal,
                        r: UserImportReq,
                        c: ReqCtx,
                        defs: List[AttributeDef],
                        gs: List[Group],
                        dup: Set[String],
                        site: Option[Domain],
                        row: UserImport.Row): IO[UserImportRowDto] = {
    val email = row.req.email.map(_.trim).filter(_.nonEmpty)
    val base = UserImportRowDto(row.line, row.req.username.trim, row.req.name.trim, email, row.groups)
    val groupIds = row.groups.traverse(g =>
      gs.find(x => x.name.equalsIgnoreCase(g) || x.id.toString == g).map(_.id).toRight(s"グループ「$g」がありません")
    )
    val pre = for {
      _ <- row.error.toLeft(())
      _ <- Either.cond(!dup(base.username.toLowerCase), (), "同じユーザー名の行がほかにもあります")
      _ <- Either.cond(!r.sendInvite || email.isDefined, (), "案内を送るには、メールアドレスが必要です")
      _ <- fromReq(row.req, defs)
      ids <- groupIds
    } yield ids
    val checked: IO[Either[String, List[UUID]]] = pre match {
      case Left(e) => IO.pure(Left(e))
      case Right(ids) =>
        dir.users.byUsername(base.username).flatMap {
          case Some(_) => IO.pure(Left(s"ユーザー名「${base.username}」は使われています"))
          case None => row.password.traverse(dir.checkPassword(None, _)).map(_.sequence.as(ids))
        }
    }
    checked.flatMap {
      case Left(e) => IO.pure(base.copy(error = e))
      case Right(_) if r.dryRun => IO.pure(base)
      case Right(ids) =>
        val pw = row.password.getOrElse(dir.randomPassword)
        // 管理者が書いたメールアドレスは確認済みとして扱う（画面からの作成と同じ）
        val ur = row.req.copy(
          email = email,
          emailVerified = email.isDefined,
          mustChangePassword = r.mustChange,
          password = Some(pw),
          groupIds = Some(ids)
        )
        createUserWith(p, ur, c, defs).flatMap {
          case Left(e) => IO.pure(base.copy(error = e.message))
          case Right(u) =>
            IO.whenA(r.sendInvite)(Site.within(site)(login.sendInvite(u, pw, r.mustChange))).as(base.copy(
              userId = Some(u.id),
              password = Option.when(row.password.isEmpty && !r.sendInvite)(pw)
            ))
        }
    }
  }

  /**
   * 利用者を対象にする重要な操作（パスワード・多要素認証・証明書・トークン）. 自分が対象のときは、本人用の入口と同じく
   * 直近のログインを求める（盗まれた Cookie で、今のパスワードを知らずに自分のアカウントを作り替えられないように）.
   */
  private def adminWebOn(req: Request[IO], id: UUID)(f: Principal => IO[Response[IO]]): IO[Response[IO]] =
    adminWeb(req)(p =>
      if id != p.id then f(p)
      else Time.now.flatMap(now => if RecentAuth.recent(p, now) then f(p) else err(ErrorCode.ReauthRequired))
    )

  /**
   * 管理者を増やす変更（管理者にする・管理者になるグループに入れる・グループを管理者にする）は画面からだけ.
   * admin のトークンが漏れても、管理者を作って画面専用の操作（他人のパスワードの設定など）に届かないようにする.
   */
  private def grantAllowed(p: Principal, isAdmin: Boolean, groupIds: List[UUID]): IO[Boolean] =
    if p.via.isInstanceOf[Via.Web] then IO.pure(true)
    else if isAdmin then IO.pure(false)
    else dir.grantsAdmin(groupIds).map(!_)

  /** grantAllowed でなければ、AdminGrantUiOnly で止める（応答は共通のエラー処理が作る）. */
  private def needGrant(p: Principal, isAdmin: Boolean, groupIds: List[UUID]): IO[Unit] =
    grantAllowed(p, isAdmin, groupIds).flatMap(ok =>
      IO.raiseUnless(ok)(sbirds.shared.AppError(ErrorCode.AdminGrantUiOnly))
    )

  /** 案内に書く URL のドメイン（空なら既定のホスト名. 登録のないホスト名は誤り）. */
  private def withSite(host: String)(f: Option[Domain] => IO[Response[IO]]): IO[Response[IO]] =
    host.trim.toLowerCase match {
      case "" => f(None)
      case h => domains.byHost(h).flatMap {
          case Some(d) => f(Some(d))
          case None => err(ErrorCode.InvalidInput, s"ホスト名「$h」はドメインに登録されていません")
        }
    }

  private def postAdminUserUnlock(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      withUser(id)(u =>
        dir.users.unlock(id) *> audited(audit, req, p, "user.unlock", audit.userTarget(u)) *> NoContent()
      )
    )

  private def postAdminUserResetMfa(req: Request[IO], id: UUID): IO[Response[IO]] =
    adminWebOn(req, id)(p =>
      withUser(id)(u =>
        factors.resetMfa(id) *> audited(audit, req, p, "mfa.reset", audit.userTarget(u)) *> NoContent()
      )
    )

  private def postAdminUserLogout(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      withUser(id)(u => revokeAll(u) *> audited(audit, req, p, "user.logout_all", audit.userTarget(u)) *> NoContent())
    )

  private def deleteAdminUserSession(req: Request[IO], id: UUID, sid: UUID): IO[Response[IO]] =
    admin(req)(p =>
      withUser(id)(u =>
        sessions.login(sid).flatMap {
          case Some(l) if l.userId == id =>
            sessions.deleteLogin(sid) *> dir.endLogin(u.id, sid) *>
              audited(audit, req, p, "session.revoke", audit.userTarget(u)) *> NoContent()
          case _ => err(ErrorCode.ItemNotFound)
        }
      )
    )

  private def deleteAdminUserConsent(req: Request[IO], id: UUID, appId: UUID): IO[Response[IO]] =
    admin(req)(p =>
      withUser(id)(u =>
        apps.deleteConsent(id, appId) *> tokens.revokeUser(id, Some(appId)) *>
          audited(audit, req, p, "consent.revoke", audit.userTarget(u), Json.obj("app" -> appId.asJson)) *>
          NoContent()
      )
    )

  private def postAdminUserAvatar(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      withUser(id)(u =>
        Conv.readImage(req, cfg.maxAvatarBytes).flatMap {
          case Left(e) => err(ErrorCode.InvalidInput, e)
          case Right(img) => dir.users.setAvatar(id, Some(img)) *>
              audited(audit, req, p, "user.avatar.update", audit.userTarget(u)) *> NoContent()
        }
      )
    )

  private def deleteAdminUserAvatar(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      withUser(id)(u =>
        dir.users.setAvatar(id, None) *> audited(audit, req, p, "user.avatar.remove", audit.userTarget(u)) *>
          NoContent()
      )
    )

  private def postAdminUserCerts(req: Request[IO], id: UUID): IO[Response[IO]] =
    adminWebOn(req, id)(p =>
      body[CertReq](req)(r =>
        withUser(id)(u =>
          okJson(me.addCert(id, r.pem).flatTap(_.traverse_(x =>
            audited(audit, req, p, "cert.add", audit.userTarget(u), Json.obj("subject" -> x.subject.asJson))
          )))
        )
      )
    )

  private def deleteAdminUserCert(req: Request[IO], id: UUID, cid: UUID): IO[Response[IO]] =
    adminWeb(req)(p =>
      factors.deleteUserCert(cid, Some(id)).flatMap(ok =>
        if ok then audited(audit, req, p, "cert.remove", Some(("user", id.toString, ""))) *> NoContent()
        else err(ErrorCode.ItemNotFound)
      )
    )

  private def postAdminUserTokens(req: Request[IO], id: UUID): IO[Response[IO]] =
    adminWebOn(req, id)(p =>
      body[TokenReq](req)(r =>
        withUser(id)(u =>
          ctx(req).flatMap { c =>
            val scopes = r.scopes.filter(TokenScopes.all.contains).distinct
            if r.name.trim.isEmpty || scopes.isEmpty then err(ErrorCode.ApiTokenNameScopeRequired)
            else
              Time.now.flatMap { now =>
                val (t, prefix) = ApiTokens.generate()
                factors.createToken(
                  u.id,
                  r.name.trim,
                  prefix,
                  Crypto.sha256(t),
                  scopes,
                  r.days.filter(_ > 0).map(d => now.plusSeconds(d.toLong * 86400))
                )
                  .flatTap(tk =>
                    audit.byPrincipal(
                      c,
                      p,
                      "token.create",
                      Some(("token", tk.id.toString, tk.name)),
                      detail = Json.obj("owner" -> u.username.asJson, "scopes" -> scopes.asJson)
                    )
                  )
                  .flatMap(tk => Ok(CreatedTokenDto(t, Conv.token(tk))))
              }
          }
        )
      )
    )

  private def getAdminGroups(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ =>
      (dir.groups.all, dir.groups.memberCounts).flatMapN((gs, cs) =>
        Ok(gs.map(g => dir.groupDto(g, cs.getOrElse(g.id, 0))))
      )
    )

  private def postAdminGroups(req: Request[IO]): IO[Response[IO]] =
    admin(req)(p =>
      body[GroupReq](req) { r =>
        groupFrom(r) match {
          case Left(e) => err(ErrorCode.InvalidInput, e)
          case Right((name, rule, pol)) =>
            (needGrant(p, r.isAdmin, r.parentIds) *> checkParents(r.parentIds.distinct, rule)).flatMap {
              case Left(e) => err(ErrorCode.InvalidInput, e)
              case Right(_) =>
                dir.groups.create(NewGroup(
                  name,
                  r.description,
                  r.parentIds.distinct,
                  r.attributes,
                  r.isAdmin,
                  rule,
                  priority = r.priority,
                  policy = pol
                )).flatMap {
                  case Left(e) => fail(e)
                  case Right(g) => dir.recomputeGroup(g) *>
                      audited(audit, req, p, "group.create", audit.groupTarget(g)) *> Ok(dir.groupDto(g, 0))
                }
            }
        }
      }
    )

  private def getAdminGroup(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(_ =>
      dir.groups.find(id).flatMap(_.fold(err(ErrorCode.GroupNotFound))(g =>
        dir.groups.effectiveMembers(id).flatMap(ms => Ok(dir.groupDto(g, ms.size)))
      ))
    )

  private def putAdminGroup(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      body[GroupReq](req) { r =>
        dir.groups.find(id).flatMap {
          case None => err(ErrorCode.GroupNotFound)
          case Some(g) =>
            groupFrom(r) match {
              case Left(e) => err(ErrorCode.InvalidInput, e)
              case Right((name, rule, pol)) =>
                val parents = r.parentIds.distinct.filterNot(_ == id)
                (needGrant(p, r.isAdmin, parents) *> checkParents(parents, rule)).flatMap {
                  case Left(e) => err(ErrorCode.InvalidInput, e)
                  case Right(_) =>
                    dir.groups.save(g.copy(
                      name = name,
                      description = r.description,
                      parentIds = parents,
                      attributes = r.attributes,
                      isAdmin = r.isAdmin,
                      rule = rule,
                      priority = r.priority,
                      policy = pol
                    )).flatMap {
                      case Left(e) => fail(e)
                      case Right(saved) =>
                        dir.recomputeGroup(saved) *> audited(
                          audit,
                          req,
                          p,
                          "group.update",
                          audit.groupTarget(saved),
                          Json.obj(
                            "parents" -> saved.parentIds.asJson,
                            "priority" -> saved.priority.asJson,
                            "policy" -> saved.policy.asJson
                          )
                        ) *>
                          dir.groups.effectiveMembers(id).flatMap(ms => Ok(dir.groupDto(saved, ms.size)))
                    }
                }
            }
        }
      }
    )

  private def deleteAdminGroup(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      dir.groups.find(id).flatMap(_.fold(err(ErrorCode.GroupNotFound))(g =>
        dir.groups.delete(id) *> audited(audit, req, p, "group.delete", audit.groupTarget(g)) *> NoContent()
      ))
    )

  private def getAdminGroupMembers(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req) { _ =>
      for {
        p <- policies.get
        d <- dir.groups.members(id).flatMap(dir.users.findMany)
        dy <- dir.groups.dynamicMembers(id).flatMap(dir.users.findMany)
        eff <- dir.groups.effectiveMembers(id)
        res <- Ok(GroupMembersDto(
          d.sortBy(_.username).map(dir.brief(_, p)),
          dy.sortBy(_.username).map(dir.brief(_, p)),
          eff.size
        ))
      } yield res
    }

  private def putAdminGroupMembers(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      body[MembersReq](req)(r =>
        needGrant(p, false, List(id)) *>
          dir.groups.setMembers(id, r.userIds) *>
          audited(
            audit,
            req,
            p,
            "group.members.set",
            Some(("group", id.toString, "")),
            Json.obj("count" -> r.userIds.size.asJson)
          ) *> NoContent()
      )
    )

  private def postAdminGroupMembers(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      body[MembersReq](req)(r =>
        needGrant(p, false, List(id)) *>
          r.userIds.traverse_(u => dir.groups.addMember(id, u)) *>
          audited(
            audit,
            req,
            p,
            "group.members.add",
            Some(("group", id.toString, "")),
            Json.obj("users" -> r.userIds.asJson)
          ) *> NoContent()
      )
    )

  private def deleteAdminGroupMember(req: Request[IO], id: UUID, uid: UUID): IO[Response[IO]] =
    admin(req)(p =>
      dir.groups.removeMember(id, uid) *>
        audited(
          audit,
          req,
          p,
          "group.members.remove",
          Some(("group", id.toString, "")),
          Json.obj("user" -> uid.asJson)
        ) *> NoContent()
    )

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

  private def postAdminExprTest(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ =>
      body[Json](req) { j =>
        val c = j.hcursor
        (c.get[String]("expression").toOption, c.get[String]("userId").toOption.flatMap(uuidParam)) match {
          case (Some(e), Some(uid)) =>
            Expr.validate(e) match {
              case Left(msg) => Ok(Json.obj("error" -> msg.asJson))
              case Right(_) =>
                dir.users.find(uid).flatMap(_.fold(err(ErrorCode.UserNotFound))(u =>
                  dir.context(u).flatMap((ctx, _) => Ok(Json.obj("value" -> Expr.eval(e, Context.of(ctx, None)))))
                ))
            }
          case _ => err(ErrorCode.GroupRuleTestInputRequired)
        }
      }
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

  private def getAdminFederation(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ => fedStore.all.flatMap(fs => Ok(fs.map(fedDto))))

  private def postAdminFederation(req: Request[IO]): IO[Response[IO]] =
    admin(req)(p =>
      body[FederationReq](req)(r =>
        fedFrom(r, None) match {
          case Left(e) => err(ErrorCode.InvalidInput, e)
          case Right(f) =>
            fedStore.create(f).flatMap {
              case Left(e) => fail(e)
              case Right(x) =>
                audited(audit, req, p, "federation.create", Some(("federation", x.id.toString, x.slug))) *>
                  Ok(fedDto(x))
            }
        }
      )
    )

  private def putAdminFederation(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      body[FederationReq](req)(r =>
        fedStore.find(id).flatMap {
          case None => err(ErrorCode.ItemNotFound)
          case Some(prev) =>
            fedFrom(r, Some(prev)) match {
              case Left(e) => err(ErrorCode.InvalidInput, e)
              case Right(f) =>
                fedStore.save(f).flatMap {
                  case Left(e) => fail(e)
                  case Right(_) =>
                    audited(audit, req, p, "federation.update", Some(("federation", id.toString, f.slug))) *>
                      Ok(fedDto(f))
                }
            }
        }
      )
    )

  private def deleteAdminFederation(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      fedStore.delete(id) *> audited(audit, req, p, "federation.delete", Some(("federation", id.toString, ""))) *>
        NoContent()
    )

  private def postAdminFederationSync(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      fedStore.find(id).flatMap {
        case None => err(ErrorCode.ItemNotFound)
        case Some(f) => ctx(req).flatMap(c => fed.sync(f, Some(p.user), c)).flatMap(m => Ok(SyncResultDto(m)))
      }
    )

  private def getAdminCertAuthorities(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ =>
      factors.authorities.flatMap(cs =>
        Ok(cs.map { a =>
          val c = Jose.parseCerts(a.pem).toOption.flatMap(_.headOption)
          CertAuthorityDto(
            a.id,
            a.name,
            c.map(_.getSubjectX500Principal.getName).getOrElse("?"),
            c.map(_.getNotAfter.toInstant),
            a.enabled,
            a.createdAt
          )
        })
      )
    )

  private def postAdminCertAuthorities(req: Request[IO]): IO[Response[IO]] =
    admin(req)(p =>
      body[CertAuthorityReq](req)(r =>
        Jose.parseCerts(r.pem) match {
          case Left(e) => err(ErrorCode.InvalidInput, e)
          case Right(cs) =>
            factors.addAuthority(
              r.name.trim.some.filter(_.nonEmpty).getOrElse(cs.head.getSubjectX500Principal.getName),
              r.pem.trim
            ).flatMap { a =>
              audited(audit, req, p, "cert_authority.add", Some(("cert_authority", a.id.toString, a.name))) *>
                Ok(CertAuthorityDto(
                  a.id,
                  a.name,
                  cs.head.getSubjectX500Principal.getName,
                  Some(cs.head.getNotAfter.toInstant),
                  true,
                  a.createdAt
                ))
            }
        }
      )
    )

  private def deleteAdminCertAuthority(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      factors.deleteAuthority(id) *>
        audited(audit, req, p, "cert_authority.delete", Some(("cert_authority", id.toString, ""))) *> NoContent()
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

  private def getAdminAudit(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ =>
      auditStore.search(auditQuery(req)).flatMap((rows, total) => Ok(AuditListDto(rows.map(auditDto), total)))
    )

  private def getAdminAuditCsv(req: Request[IO]): IO[Response[IO]] =
    admin(req) { p =>
      val header = "id,at,actor,via,action,target_type,target_id,target_name,ip,user_agent,success,detail\n"
      val rows = auditStore.stream(auditQuery(req).copy(limit = Int.MaxValue)).map { r =>
        List(
          r.id.toString,
          r.at.toString,
          r.actorName.getOrElse(""),
          r.via,
          r.action,
          r.targetType.getOrElse(""),
          r.targetId.getOrElse(""),
          r.targetName.getOrElse(""),
          r.ip.getOrElse(""),
          r.userAgent.getOrElse(""),
          r.success.toString,
          r.detail.noSpaces
        ).map(Csv.quoted).mkString(",") + "\n"
      }
      audited(audit, req, p, "audit.export", None) *>
        IO.pure(
          Response[IO](Status.Ok).withEntity((fs2.Stream.emit("﻿" + header) ++ rows).through(fs2.text.utf8.encode))
            .withContentType(`Content-Type`(MediaType.text.csv, Charset.`UTF-8`))
            .putHeaders(
              "Content-Disposition" -> "attachment; filename=\"sruru-audit.csv\"",
              "Cache-Control" -> "no-store"
            )
        )
    }

  private def postAdminAuditVerify(req: Request[IO]): IO[Response[IO]] =
    admin(req)(p =>
      auditStore.verify.flatMap((n, broken) =>
        audited(
          audit,
          req,
          p,
          "audit.verify",
          None,
          Json.obj("checked" -> n.asJson, "brokenAt" -> broken.asJson)
        ) *> Ok(AuditVerifyDto(n, broken))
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

  // ------------------------------------------------------------------ ユーザー

  private def userDto(u: User): IO[UserDto] =
    (dir.membership(u), dir.hasMfa(u.id), policies.get, Time.now, dir.groups.staticGroupIds(u.id)).mapN(
      (m, mfa, p, now, direct) =>
        dir.userDto(u, m, mfa, p, now, direct)
    )

  private def listUsers(req: Request[IO]): IO[UserListDto] = {
    val query = UserQuery(
      param(req, "q"),
      param(req, "status"),
      param(req, "groupId").flatMap(uuidParam),
      param(req, "source"),
      qInt(req, "limit", 50, 500),
      qInt(req, "offset", 0, Int.MaxValue)
    )
    for {
      now <- Time.now
      p <- policies.get
      res <- dir.users.list(query, now)
      ms <- dir.groups.memberships(res._1.map(_.id))
      mfa <- factors.usersWithTotp(Some(res._1.map(_.id)))
    } yield UserListDto(
      res._1.map(u => dir.userDto(u, ms.getOrElse(u.id, Membership(Nil)), mfa(u.id), p, now)),
      res._2
    )
  }

  private def fromReq(r: UserReq, defs: List[AttributeDef]): Either[String, User => User] =
    for {
      name <- dir.validUsername(r.username)
      email <- dir.validEmail(r.email)
      attrs <- Attrs.validate(defs, r.attributes, onlyEditable = false, Json.obj())
    } yield (u: User) =>
      u.copy(
        username = name,
        name = r.name.trim.some.filter(_.nonEmpty).getOrElse(name),
        email = email,
        emailVerified = r.emailVerified,
        givenName = r.givenName.filter(_.nonEmpty),
        familyName = r.familyName.filter(_.nonEmpty),
        isAdmin = r.isAdmin,
        disabled = r.disabled,
        mustChangePassword = r.mustChangePassword,
        attributes = attrs,
        locale = r.locale.filter(_.nonEmpty),
        zoneinfo = r.zoneinfo.filter(_.nonEmpty),
        phoneNumber = r.phoneNumber.filter(_.nonEmpty)
      )

  private def createUser(p: Principal, r: UserReq, c: ReqCtx): Res[UserDto] =
    dir.users.attributeDefs.flatMap(createUserWith(p, r, c, _)).flatMap(_.traverse(userDto))

  /** 利用者を作る（確かめ・グループ・確認のメール・監査ログまで）. 属性の定義は呼ぶ側が渡す（一括登録では1回だけ読む）. */
  private def createUserWith(p: Principal, r: UserReq, c: ReqCtx, defs: List[AttributeDef]): Res[User] = {
    val imported = r.passwordHash.map(_.trim).filter(_.nonEmpty)
    if imported.isDefined && r.password.exists(_.nonEmpty) then Res.fail(ErrorCode.PasswordAndHashBoth)
    // 移行のための取り込み: 形の正しい bcrypt・Argon2id だけ（ログインに成功したときに Argon2id に置き換わる）
    else if imported.exists(h => !Passwords.acceptable(h)) then Res.fail(ErrorCode.PasswordHashUnsupported)
    else
      fromReq(r, defs) match {
        case Left(e) => Res.fail(ErrorCode.InvalidInput, e)
        case Right(f) =>
          grantAllowed(p, r.isAdmin, r.groupIds.getOrElse(Nil)).ifM(
            createChecked(p, r, c, f, imported),
            Res.fail(ErrorCode.AdminGrantUiOnly)
          )
      }
  }

  private def createChecked(p: Principal,
                            r: UserReq,
                            c: ReqCtx,
                            f: User => User,
                            imported: Option[String]): Res[User] =
    r.password.filter(_.nonEmpty).traverse(pw => dir.checkPassword(None, pw)).map(_.sequence).flatMap {
      case Left(e) => Res.fail(ErrorCode.InvalidInput, e)
      case Right(_) =>
        r.password.filter(_.nonEmpty).traverse(Directory.hash).map(_.orElse(imported)).flatMap(h =>
          dir.users.create(NewUser(r.username.trim, None, r.name, passwordHash = h, isService = r.isService))
        ).flatMap {
          case Left(e) => Res.fail(e)
          case Right(u0) =>
            dir.users.save(f(u0)).flatMap {
              case Left(e) => dir.users.delete(u0.id) *> Res.fail(e)
              case Right(u) =>
                r.groupIds.traverse_(gs => gs.traverse_(g => dir.groups.addMember(g, u.id))) *>
                  dir.recomputeUser(u) *>
                  // 未確認のアドレスで作ったら、本人に確認のメールを送る（サービス用のアカウントには送らない）
                  IO.whenA(!u.emailVerified && !u.isService)(login.sendEmailVerification(u)) *>
                  audit.byPrincipal(
                    c,
                    p,
                    "user.create",
                    audit.userTarget(u),
                    // 取り込んだハッシュは、種類だけを残す（値は残さない）
                    detail = imported.fold(Json.obj())(h =>
                      Json.obj("passwordHash" -> Passwords.kind(h).asJson)
                    )
                  ).as(Right(u))
            }
        }
    }

  private def updateUser(p: Principal, id: UUID, r: UserReq, c: ReqCtx): Res[UserDto] =
    // 既存のユーザーのパスワードを、ハッシュで差し替える入口は作らない（取り込みは作成のときだけ）
    if r.passwordHash.exists(_.trim.nonEmpty) then Res.fail(ErrorCode.PasswordHashCreateOnly)
    else
      (dir.users.find(id), dir.users.attributeDefs).tupled.flatMap {
        case (None, _) => Res.fail(ErrorCode.UserNotFound)
        case (Some(u), defs) =>
          fromReq(r, defs) match {
            case Left(e) => Res.fail(ErrorCode.InvalidInput, e)
            case Right(f) =>
              val next = f(u)
              if u.id == p.id && (!next.isAdmin && u.isAdmin || next.disabled) then
                Res.fail(ErrorCode.AdminSelfDemote)
              // メールアドレスはパスワードの再設定の宛先になるので、トークンからは変えさせない
              else if (next.email != u.email || next.emailVerified != u.emailVerified) && !p.via.isInstanceOf[Via.Web]
              then
                Res.fail(ErrorCode.EmailChangeUiOnly)
              else
                updateChecked(p, id, r, c, u, next)
          }
      }

  private def updateChecked(p: Principal, id: UUID, r: UserReq, c: ReqCtx, u: User, next: User): Res[UserDto] =
    dir.groups.staticGroupIds(id).flatMap(cur =>
      grantAllowed(p, next.isAdmin && !u.isAdmin, r.groupIds.getOrElse(Nil).filterNot(cur.contains))
    ).flatMap {
      case false => Res.fail(ErrorCode.AdminGrantUiOnly)
      case true =>
        dir.users.save(next).flatMap {
          case Left(e) => Res.fail(e)
          case Right(saved) =>
            val becameDisabled = saved.disabled && !u.disabled
            r.groupIds.traverse_(gs =>
              dir.groups.staticGroupIds(id).flatMap { cur =>
                (gs.filterNot(cur.contains).traverse_(g => dir.groups.addMember(g, id)) *>
                  cur.filterNot(gs.contains).traverse_(g => dir.groups.removeMember(g, id)))
              }
            ) *>
              IO.whenA(becameDisabled)(revokeAll(saved)) *> dir.recomputeUser(saved) *>
              audit.byPrincipal(
                c,
                p,
                if becameDisabled then "user.disable" else "user.update",
                audit.userTarget(saved),
                detail = Json.obj("changes" -> diff(u, saved))
              ) *> userDto(saved).map(Right(_))
        }
    }

  private def diff(a: User, b: User): Json = {
    val pairs = List(
      "username" -> (a.username, b.username),
      "name" -> (a.name, b.name),
      "email" -> (a.email.getOrElse(""), b.email.getOrElse("")),
      "isAdmin" -> (a.isAdmin.toString, b.isAdmin.toString),
      "disabled" -> (a.disabled.toString, b.disabled.toString),
      "attributes" -> (a.attributes.noSpaces, b.attributes.noSpaces)
    )
    Json.fromFields(pairs.filter((_, v) => v._1 != v._2).map((k, v) =>
      k -> Json.obj("from" -> v._1.asJson, "to" -> v._2.asJson)
    ))
  }

  /** すべてのログインを終わらせ、トークンを失効させる. */
  private def revokeAll(u: User): IO[Unit] =
    dir.revokeEverything(u, None)

  private def userDetail(u: User): IO[UserDetailDto] =
    for {
      d <- userDto(u)
      now <- Time.now
      ls <- sessions.loginsOfUser(u.id, now)
      ts <- factors.tokens(u.id)
      cs <- factors.userCerts(u.id)
      ids <- fedStore.identitiesOf(u.id)
      fs <- fedStore.all
      cons <- apps.consents(u.id)
      as <- apps.all
      appBrief <- login.appBrief
    } yield UserDetailDto(
      d,
      ls.map(Conv.session(_, None)),
      ts.map(Conv.token(_)),
      cs.map(Conv.cert),
      ids.map(i =>
        IdentityDto(
          i.providerId,
          fs.find(_.id == i.providerId).map(_.name).getOrElse("?"),
          i.subject,
          i.email,
          i.lastLoginAt
        )
      ),
      cons.flatMap((a, s, t) => as.find(_.id == a).map(x => ConsentDto(appBrief(x), s, t)))
    )

  private def policyEditorsDto(id: UUID): IO[PolicyEditorsDto] =
    for {
      p <- policies.get
      ed <- dir.groups.policyEditors(id)
      us <- dir.users.findMany(ed._1)
      gs <- dir.groups.findMany(ed._2)
    } yield PolicyEditorsDto(
      us.sortBy(_.username).map(dir.brief(_, p)),
      gs.sortBy(_.name.toLowerCase).map(g => GroupBrief(g.id, g.name))
    )

  /** グループのポリシーを編集できる人（ユーザー・グループ）. */
  private def getAdminGroupPolicyEditors(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(_ =>
      dir.groups.find(id).flatMap(_.fold(err(ErrorCode.GroupNotFound))(_ => policyEditorsDto(id).flatMap(Ok(_))))
    )

  private def putAdminGroupPolicyEditors(req: Request[IO], id: UUID): IO[Response[IO]] =
    admin(req)(p =>
      body[PolicyEditorsReq](req)(r =>
        (
          dir.groups.find(id),
          dir.users.findMany(r.userIds.distinct),
          dir.groups.findMany(r.groupIds.distinct)
        ).tupled.flatMap {
          case (None, _, _) => err(ErrorCode.GroupNotFound)
          case (_, us, _) if us.size != r.userIds.distinct.size => err(ErrorCode.UserNotFound)
          case (_, _, gs) if gs.size != r.groupIds.distinct.size => err(ErrorCode.GroupNotFound)
          case (Some(g), us, gs) =>
            dir.groups.setPolicyEditors(id, us.map(_.id), gs.map(_.id)) *>
              audited(
                audit,
                req,
                p,
                "group.policy_editors.update",
                audit.groupTarget(g),
                Json.obj("users" -> us.map(_.username).asJson, "groups" -> gs.map(_.name).asJson)
              ) *> policyEditorsDto(id).flatMap(Ok(_))
        }
      )
    )

  private def withUser(id: UUID)(f: User => IO[Response[IO]]): IO[Response[IO]] =
    dir.users.find(id).flatMap(_.fold(err(ErrorCode.UserNotFound))(f))

  // ------------------------------------------------------------------ グループ

  private def groupFrom(r: GroupReq): Either[String, (String, Option[GroupRule], Option[GroupPolicy])] =
    for {
      name <- Either.cond(r.name.trim.nonEmpty && r.name.trim.length <= 200, r.name.trim, "グループ名を入力してください")
      _ <- Either.cond(r.attributes.isObject, (), "属性は JSON のオブジェクトで指定してください")
      rule <- r.rule.filterNot(_.isNull).traverse(j =>
        j.as[GroupRule].left.map(_ => "ルールの形式が正しくありません").flatMap(GroupRule.validate)
      )
      _ <- Either.cond(!(r.isAdmin && rule.isDefined), (), "管理者のグループには条件（動的なメンバー）を付けられません")
      pol <- GroupPolicyCheck.validate(r.policy)
    } yield (name, rule, pol)

  /**
   * 親グループの確認: すべて存在すること. 条件（動的なメンバー）を付けるグループは、管理者のグループの下に置けない
   * （親のどれかが管理者なら、このグループのメンバーも管理者になるため. 条件で管理者が決まらないように）.
   */
  private def checkParents(parents: List[UUID], rule: Option[GroupRule]): IO[Either[String, Unit]] =
    dir.groups.all.map { all =>
      val byId = all.map(g => g.id -> g).toMap
      parents.find(p => !byId.contains(p)).map(_ => "親のグループが見つかりません").toLeft(())
        .flatMap(_ =>
          Either.cond(
            rule.isEmpty || !Membership.expand(parents, byId).isAdmin,
            (),
            "管理者のグループ（またはその子）の下には、条件でメンバーを決めるグループを置けません"
          )
        )
    }

  // ------------------------------------------------------------------ アプリケーション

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
      Some(a.createdAt)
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
      now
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

  // ------------------------------------------------------------------ 外部の IdP

  private def fedDto(p: FederationProvider): FederationDto = {
    val sync = fed.syncConfig(p).map(j =>
      j.mapObject(_.filterKeys(k => !Set("serviceAccountJson", "clientSecret").contains(k)))
        .deepMerge(Json.obj("hasKey" -> j.hcursor.downField(
          "serviceAccountJson"
        ).focus.orElse(j.hcursor.downField("clientSecret").focus).isDefined.asJson))
    )
    FederationDto(
      p.id,
      p.slug,
      p.kind,
      p.name,
      p.enabled,
      p.issuer,
      p.clientId,
      box.decrypt(p.clientSecretEnc, Secrets.clientSecret(p.id)).exists(_.nonEmpty),
      p.scopes,
      p.subjectClaim,
      p.jit,
      p.linkByEmail,
      p.allowedDomains,
      p.defaultGroups,
      p.trustMfa,
      p.trustEmail,
      p.syncEnabled,
      sync.getOrElse(Json.obj()),
      p.syncIntervalMin,
      p.lastSyncAt,
      p.lastSyncResult,
      fed.callbackUrl(p.slug)
    )
  }

  private def fedFrom(r: FederationReq, prev: Option[FederationProvider]): Either[String, FederationProvider] =
    for {
      _ <- Either.cond(r.slug.matches("^[a-z0-9][a-z0-9-]{0,62}$"), (), "スラッグは英小文字・数字・ハイフンにしてください")
      _ <- Either.cond(Set("google", "entra", "oidc").contains(r.kind), (), "種類は google・entra・oidc です")
      _ <- Either.cond(
        org.http4s.Uri.fromString(r.issuer.trim).toOption.exists(u =>
          sruru.federation.UpstreamOidc.safeEndpoint(r.issuer.trim, u)
        ),
        (),
        "issuer は https:// で始まる URL にしてください"
      )
      // issuer を変えたら、シークレットも入れ直してもらう（保存済みのシークレットを別のサーバーへ送らせない）
      _ <- Either.cond(
        prev.forall(p => p.issuer == r.issuer.trim.stripSuffix("/") && p.kind == r.kind) ||
          r.clientSecret.exists(_.nonEmpty),
        (),
        "issuer や種類を変えたときは、クライアントシークレットも入力し直してください"
      )
      _ <- Either.cond(r.clientId.trim.nonEmpty, (), "クライアント ID を入力してください")
      _ <- Either.cond(r.syncIntervalMin >= 5, (), "同期の間隔は5分以上にしてください")
    } yield {
      // シークレット・同期の設定は、送られたときだけ変える（同期の設定は秘密でない項目を前の値に重ねる）
      val prevSync = prev.flatMap(fed.syncConfig)
      val sync = r.syncConfig.filterNot(_.isNull).map(j =>
        prevSync.fold(j)(_.deepMerge(j.dropNullValues).deepMerge(
          Json.fromFields(j.asObject.toList.flatMap(_.toList).filter((_, v) =>
            v.asString.exists(_.nonEmpty) || !v.isString
          ))
        ))
      )
        .orElse(prevSync)
      val id = prev.map(_.id).getOrElse(UUID.randomUUID())
      FederationProvider(
        id,
        r.slug,
        r.kind,
        r.name.trim,
        r.enabled,
        r.issuer.trim.stripSuffix("/"),
        r.clientId.trim,
        r.clientSecret.filter(_.nonEmpty).map(box.encrypt(_, Secrets.clientSecret(id)))
          .orElse(prev.map(_.clientSecretEnc)).getOrElse(box.encrypt("", Secrets.clientSecret(id))),
        r.scopes,
        r.subjectClaim,
        r.jit,
        r.linkByEmail,
        r.allowedDomains.map(_.trim).filter(_.nonEmpty),
        r.defaultGroups,
        r.trustMfa,
        r.trustEmail,
        r.syncEnabled,
        sync.map(j => box.encrypt(j.noSpaces, Secrets.syncConfig(id))),
        r.syncIntervalMin,
        prev.flatMap(_.lastSyncAt),
        prev.flatMap(_.lastSyncResult),
        prev.map(_.createdAt).getOrElse(Instant.now())
      )
    }

  // ------------------------------------------------------------------ 監査ログ

  private def auditQuery(req: Request[IO]): AuditQuery = {
    def instant(s: String) = scala.util.Try(Instant.parse(s)).toOption.orElse(scala.util.Try(
      java.time.LocalDateTime.parse(s).atZone(sbirds.http.TimeZones.DefaultZone).toInstant
    ).toOption).orElse(scala.util.Try(java.time.LocalDate.parse(s).atStartOfDay(
      sbirds.http.TimeZones.DefaultZone
    ).toInstant).toOption)
    AuditQuery(
      param(req, "q"),
      param(req, "action"),
      param(req, "actorId").flatMap(uuidParam),
      param(req, "targetId"),
      param(req, "from").flatMap(instant),
      param(req, "to").flatMap(instant),
      param(req, "success").map(_ == "true"),
      param(req, "via"),
      qInt(req, "limit", 100, 1000),
      qInt(req, "offset", 0, Int.MaxValue)
    )
  }

  private def auditDto(r: AuditRow): AuditDto =
    AuditDto(
      r.id,
      r.at,
      r.actorId,
      r.actorName,
      r.via,
      r.action,
      r.targetType,
      r.targetId,
      r.targetName,
      r.ip,
      r.userAgent,
      r.success,
      r.detail
    )

}
