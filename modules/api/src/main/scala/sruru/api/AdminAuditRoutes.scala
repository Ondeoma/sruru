package sruru.api

import cats.effect.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.circe.CirceEntityCodec.*
import org.http4s.headers.`Content-Type`
import sruru.db.*
import sbirds.shared.Csv
import sruru.shared.*

import java.time.Instant

/** 管理 API: 監査ログ（検索・CSV の書き出し・改ざんの確かめ）. */
final class AdminAuditRoutes(auditStore: AuditStore,
                             audit: AuditService,
                             val auth: SessionAuth)
  extends RouteSupport {

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "api" / "admin" / "audit" => getAdminAudit(req)
    case req @ GET -> Root / "api" / "admin" / "audit.csv" => getAdminAuditCsv(req)
    case req @ POST -> Root / "api" / "admin" / "audit" / "verify" => postAdminAuditVerify(req)
  }

  private def getAdminAudit(req: Request[IO]): IO[Response[IO]] =
    admin(req)(_ =>
      auditStore.search(auditQuery(req)).flatMap((rows, total) =>
        Ok(AuditListDto(rows.map(AdminAuditRoutes.auditDto), total))
      )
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
}

object AdminAuditRoutes {

  def auditDto(r: AuditRow): AuditDto =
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
