package sruru.api

import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import sruru.core.*
import sruru.db.*
import sruru.shared.*

import java.util.UUID

/** 管理 API: グループ（メンバー・ポリシーを編集できる人・動的なメンバーの式の試し）. */
final class AdminGroupRoutes(dir: Directory,
                             policies: PolicyService,
                             audit: AuditService,
                             val auth: SessionAuth)
  extends RouteSupport {

  private val grants = new AdminGrants(dir)

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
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
    case req @ POST -> Root / "api" / "admin" / "expr" / "test" => postAdminExprTest(req)
  }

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
            (grants.need(p, r.isAdmin, r.parentIds) *> checkParents(r.parentIds.distinct, rule)).flatMap {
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
                (grants.need(p, r.isAdmin, parents) *> checkParents(parents, rule)).flatMap {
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
        grants.need(p, false, List(id)) *>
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
        grants.need(p, false, List(id)) *>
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
}
