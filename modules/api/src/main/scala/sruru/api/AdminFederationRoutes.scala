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
import sbirds.auth.SecretBox
import sruru.shared.*

import java.time.Instant
import java.util.UUID

/** 管理 API: 外部の IdP（ログイン・ディレクトリの同期）と、証明書でのログインの認証局. */
final class AdminFederationRoutes(factors: FactorStore,
                                  fedStore: FederationStore,
                                  fed: FederationService,
                                  audit: AuditService,
                                  box: SecretBox,
                                  val auth: SessionAuth)
  extends RouteSupport {

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "api" / "admin" / "federation" => getAdminFederation(req)
    case req @ POST -> Root / "api" / "admin" / "federation" => postAdminFederation(req)
    case req @ PUT -> Root / "api" / "admin" / "federation" / UuidVar(id) => putAdminFederation(req, id)
    case req @ DELETE -> Root / "api" / "admin" / "federation" / UuidVar(id) => deleteAdminFederation(req, id)
    case req @ POST -> Root / "api" / "admin" / "federation" / UuidVar(id) / "sync" => postAdminFederationSync(req, id)
    case req @ GET -> Root / "api" / "admin" / "cert-authorities" => getAdminCertAuthorities(req)
    case req @ POST -> Root / "api" / "admin" / "cert-authorities" => postAdminCertAuthorities(req)
    case req @ DELETE -> Root / "api" / "admin" / "cert-authorities" / UuidVar(id) => deleteAdminCertAuthority(req, id)
  }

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
}
