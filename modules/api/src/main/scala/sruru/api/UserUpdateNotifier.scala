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
 * 利用者の情報（メールアドレス・名前・属性など）が変わったこと、使えなくなったことを、使っているアプリへ知らせる
 * （ログインし直さなくても、アプリの表示を新しい値にできるように. 使えなくなった人をアプリでも止められるように）.
 *
 * 知らせる先は OIDC のクライアントの user_update_uri. 本文は `user_update_token=<JWT>`（application/x-www-form-urlencoded）.
 * JWT は ID トークンと同じ鍵で署名する（typ は secevent+jwt）. 種類は送る時点の状態で決める（UserAccess と同じ条件）.
 *  - 使える人（有効で、アプリを使えて、同意がある）: events に user-updated. claims に ID トークンと同じ作り方のクレーム
 *    （クライアントのスコープ・クレームの対応. メールアドレスは確認済みのものだけ）.
 *  - それ以外: events に user-revoked と理由（disabled・access_removed・consent_revoked・deleted）. claims は入れない.
 *    消した人には、積んだときに控えた sub で送る.
 * 2xx が返れば送れたことにする. 送れなければ間を空けて送り直す（user_update_outbox）. 送る時に最新の状態で作るので、続けて変わっても1回にまとまる.
 * アプリへの送信が続けて失敗したら（UserUpdateStore.PauseAfter 回）、そのアプリへは間を延ばしながら一時的に送らない
 * （app_notify_health. 期限が来たら1件だけ試し、送れたら元に戻す. 管理画面からすぐ再開できる）.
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

  private val access = new UserAccess(apps, dir.groups)

  def loop: IO[Nothing] =
    Loops.every(5.seconds, 5.seconds, ErrorCode.UserUpdateNotifyFailed)(store.process(20, paused)(send).void)

  /** 続けて失敗したアプリへの知らせを止めた（管理画面のアプリの設定で、状態を見て再開できる）. */
  private def paused(appId: UUID, h: NotifyHealth): IO[Unit] =
    sbirds.observe.Metrics.count("sruru.user_update.paused") *>
      sbirds.observe.Log.report(
        ErrorCode.UserUpdateNotifyPaused,
        s"$appId: 続けて ${h.failures} 回失敗（${h.lastError.getOrElse("")}）. ${h.pausedUntil.fold("")(_.toString)} まで止めます"
      )

  /** 1件を送る. アプリ・知らせる先が無い（無効なアプリも）なら送らない. */
  def send(p: PendingUserUpdate): IO[OutboxResult] =
    domains.byHost(p.domain).flatMap(site =>
      // そのアプリを使ったホスト名として作る（iss・画像の URL・アプリの表示名がそのホスト名のものになる）
      Site.within(site)(
        (users.find(p.userId), apps.find(p.appId), apps.oidc(p.appId)).tupled.flatMap {
          case (u, Some(app), Some(c)) if app.enabled =>
            c.userUpdateUri.flatMap(Uri.fromString(_).toOption) match {
              case None => IO.pure(OutboxResult.Skip("送る先がありません"))
              case Some(uri) => u match {
                  case Some(u) => access.check(u, app, c).flatMap {
                      // 渡してよいのは、いまもそのアプリを使える人の、同意した範囲の値だけ（トークンの発行と同じ条件）
                      case Right((m, scopes)) =>
                        claims.build(u, m, app, c, scopes).flatMap(values =>
                          post(c, uri, Claims.sub(u, c), UserUpdateNotifier.updated(values), p.domain)
                        )
                      case Left(reason) => post(c, uri, Claims.sub(u, c), UserUpdateNotifier.revoked(reason), p.domain)
                    }
                  // 消した人: 積んだときに控えた sub で知らせる
                  case None => p.sub match {
                      case Some(sub) =>
                        post(c, uri, sub, UserUpdateNotifier.revoked(RevokeReason.Deleted), p.domain)
                      case None => IO.pure(OutboxResult.Skip("利用者がいません（sub の控えもありません）"))
                    }
                }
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

  /** 署名した JWT を送る. body: events（と claims）. */
  private def post(c: OidcClientConfig,
                   uri: Uri,
                   sub: String,
                   body: List[(String, Json)],
                   domain: String): IO[OutboxResult] =
    for {
      now <- Time.now
      k <- keys.active(c.signingAlg)
      token = Jose.sign(
        k,
        Json.fromFields(
          List(
            "iss" -> cfg.urlOf(domain).asJson,
            "aud" -> c.clientId.asJson,
            "iat" -> now.getEpochSecond.asJson,
            "exp" -> now.plusSeconds(300).getEpochSecond.asJson,
            "jti" -> UUID.randomUUID().toString.asJson,
            "sub" -> sub.asJson
          ) ++ body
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

  /** JWT の events に入れる種類: 使える人の値が変わった（受け手は、止めていたなら戻す合図にもする）. */
  val Event = "urn:sbirds:event:user-updated"

  /** JWT の events に入れる種類: 使えなくなった. */
  val RevokedEvent = "urn:sbirds:event:user-revoked"

  private def updated(values: Json): List[(String, Json)] =
    List("events" -> Json.obj(Event -> Json.obj()), "claims" -> values)

  private def revoked(reason: RevokeReason): List[(String, Json)] =
    List("events" -> Json.obj(RevokedEvent -> Json.obj("reason" -> reason.value.asJson)))
}
