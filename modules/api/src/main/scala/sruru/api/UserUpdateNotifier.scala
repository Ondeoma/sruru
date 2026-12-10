package sruru.api

import sbirds.db.OutboxResult
import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import org.http4s.*
import org.http4s.client.Client
import sruru.core.*
import sruru.db.*
import sruru.security.*

import java.util.UUID
import scala.concurrent.duration.*

/**
 * 利用者の情報（メールアドレス・名前・属性など）が変わったことを、使っているアプリへ知らせる
 * （ログインし直さなくても、アプリの表示を新しい値にできるように）.
 *
 * 知らせる先は OIDC のクライアントの user_update_uri. 本文は `user_update_token=<JWT>`（application/x-www-form-urlencoded）.
 * JWT は ID トークンと同じ鍵で署名し（typ は secevent+jwt）、claims に ID トークンと同じ作り方のクレーム
 * （クライアントのスコープ・クレームの対応. メールアドレスは確認済みのものだけ）を入れる. 2xx が返れば送れたことにする.
 * 送れなければ間を空けて送り直す（user_update_outbox）. 送る時に最新の値を作るので、続けて変わっても1回にまとまる.
 */
final class UserUpdateNotifier(store: UserUpdateStore,
                               users: UserStore,
                               apps: AppStore,
                               dir: Directory,
                               claims: Claims,
                               domains: Domains,
                               keys: KeyService,
                               http: Client[IO],
                               cfg: ApiConfig) {

  def loop: IO[Nothing] =
    Loops.every(5.seconds, 5.seconds, ErrorCode.UserUpdateNotifyFailed)(store.process(20)(send).void)

  /** 1件を送る. 利用者・アプリ・知らせる先が無くなっていれば送らない. */
  def send(p: PendingUserUpdate): IO[OutboxResult] =
    domains.byHost(p.domain).flatMap(site =>
      // そのアプリを使ったホスト名として作る（iss・画像の URL・アプリの表示名がそのホスト名のものになる）
      Site.within(site)(
        (users.find(p.userId), apps.find(p.appId), apps.oidc(p.appId)).tupled.flatMap {
          case (Some(u), Some(app), Some(c)) if app.enabled && !u.disabled =>
            (
              IO.pure(c.userUpdateUri.flatMap(Uri.fromString(_).toOption)),
              dir.membership(u),
              allowedScopes(u, app, c)
            ).tupled
              .flatMap {
                // 渡してよいのは、いまもそのアプリを使える人の、同意した範囲の値だけ（トークンの発行と同じ条件）
                case (Some(uri), m, Some(scopes)) => usable(app, m).ifM(
                    post(u, m, app, c, uri, scopes, p.domain),
                    IO.pure(OutboxResult.Skip("このアプリを使えない利用者です"))
                  )
                case _ => IO.pure(OutboxResult.Skip("送る先・同意がありません"))
              }
          case _ => IO.pure(OutboxResult.Skip("送る先がありません"))
        }
      )
    ).handleErrorWith(e => IO.pure(OutboxResult.Retry(e.getMessage)))
      .flatTap {
        case OutboxResult.Retry(e) =>
          sbirds.observe.Metrics.count("sruru.user_update.sent", "result" -> "retry") *>
            sbirds.observe.Log.report(ErrorCode.UserUpdateNotifyFailed, s"${p.appId}: $e", new RuntimeException(e))
        case r => sbirds.observe.Metrics.count("sruru.user_update.sent", "result" -> r.productPrefix.toLowerCase)
      }

  /** アクセスを制限したアプリなら、許したグループに入っているか. */
  private def usable(app: Application, m: Membership): IO[Boolean] =
    if !app.restrictAccess then IO.pure(true) else apps.accessGroups(app.id).map(_.exists(m.ids.contains))

  /** 渡すスコープ. 同意を求めるクライアントでは同意した分だけ（同意が取り消されていれば None で、送らない）. */
  private def allowedScopes(u: User, app: Application, c: OidcClientConfig): IO[Option[Set[String]]] =
    if c.consent != "explicit" then IO.pure(Some(c.scopes.toSet))
    else apps.consent(u.id, app.id).map(_.map(_.toSet.intersect(c.scopes.toSet)))

  private def post(u: User,
                   m: Membership,
                   app: Application,
                   c: OidcClientConfig,
                   uri: Uri,
                   scopes: Set[String],
                   domain: String): IO[OutboxResult] =
    for {
      values <- claims.build(u, m, app, c, scopes)
      now <- Time.now
      k <- keys.active(c.signingAlg)
      token = Jose.sign(
        k,
        Json.obj(
          "iss" -> cfg.urlOf(domain).asJson,
          "aud" -> c.clientId.asJson,
          "iat" -> now.getEpochSecond.asJson,
          "exp" -> now.plusSeconds(300).getEpochSecond.asJson,
          "jti" -> UUID.randomUUID().toString.asJson,
          "sub" -> Claims.sub(u, c).asJson,
          "events" -> Json.obj(UserUpdateNotifier.Event -> Json.obj()),
          "claims" -> values
        ),
        "secevent+jwt"
      )
      req = Request[IO](Method.POST, uri)
        .withEntity(UrlForm("user_update_token" -> token))
      status <- sbirds.observe.Telemetry.span("user_update.notify", "client_id" -> c.clientId)(
        http.run(req).use(r => IO.pure(r.status)).timeout(10.seconds)
      )
    } yield
      if status.isSuccess then OutboxResult.Sent
      else OutboxResult.Retry(s"HTTP ${status.code}")
}

object UserUpdateNotifier {

  /** JWT の events に入れる種類. */
  val Event = "urn:sbirds:event:user-updated"
}
