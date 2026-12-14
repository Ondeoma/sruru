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

/** 管理 API: 利用者（作成・変更・削除・一括登録・パスワード・多要素認証・ログイン・同意・画像・証明書・トークン）. */
final class AdminUserRoutes(dir: Directory,
                            factors: FactorStore,
                            sessions: SessionStore,
                            tokens: TokenStore,
                            apps: AppStore,
                            fedStore: FederationStore,
                            me: MeRoutes,
                            login: LoginService,
                            policies: PolicyService,
                            audit: AuditService,
                            domains: Domains,
                            val auth: SessionAuth,
                            cfg: ApiConfig)
  extends RouteSupport {

  private val grants = new AdminGrants(dir)

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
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
  }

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
          grants.allowed(p, r.isAdmin, r.groupIds.getOrElse(Nil)).ifM(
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
      grants.allowed(p, next.isAdmin && !u.isAdmin, r.groupIds.getOrElse(Nil).filterNot(cur.contains))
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

  private def withUser(id: UUID)(f: User => IO[Response[IO]]): IO[Response[IO]] =
    dir.users.find(id).flatMap(_.fold(err(ErrorCode.UserNotFound))(f))
}
