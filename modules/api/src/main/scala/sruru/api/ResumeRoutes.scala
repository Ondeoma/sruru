package sruru.api

import cats.effect.*
import cats.syntax.all.*
import org.http4s.*
import sruru.core.ErrorCode
import sruru.db.*

import java.util.UUID

/** /auth/resume?req=…: ログイン・同意の画面の後に、要求の種類（OIDC・SAML）ごとの続きへ戻る. */
final class ResumeRoutes(tokens: TokenStore,
                         handlers: Map[String, (Request[IO], AuthRequest) => IO[Response[IO]]],
                         gate: AuthGate)
  extends org.http4s.dsl.Http4sDsl[IO] {

  val routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ GET -> Root / "auth" / "resume" => getAuthResume(req)
  }

  private def getAuthResume(req: Request[IO]): IO[Response[IO]] =
    req.params.get("req").flatMap(s => scala.util.Try(UUID.fromString(s)).toOption) match {
      case None => gate.errorPage(ErrorCode.AuthRequestInvalid)
      case Some(id) =>
        // 要求を受けたドメイン（ホスト名）でだけ続きを行う（ほかのホスト名のログイン・ポリシーで完了させない）
        (Time.now.flatMap(now => tokens.request(id, now)), Site.host).mapN((r, d) =>
          r.filter(_.domain == d)
        ).flatMap {
          case None => gate.errorPage(ErrorCode.AuthRequestExpired)
          case Some(r) => handlers.get(r.protocol).fold(gate.errorPageAs(
              ErrorCode.AuthRequestUnknown,
              ErrorCode.AuthRequestUnknown.message,
              r.protocol
            ))(_(req, r))
        }
    }
}
