package sruru.api

import cats.effect.*
import cats.syntax.all.*
import doobie.*
import io.circe.Json
import io.circe.syntax.*
import sbirds.auth.SecretBox
import sbirds.db.JobLock
import sbirds.http.SecretRewrap
import sbirds.observe.Log
import sbirds.shared.LibErrorCode
import sruru.db.SettingsStore

import java.util.UUID
import scala.concurrent.duration.*

/**
 * DB に暗号化して持つ秘密の値の文脈（AAD）と、起動のときの書き直し.
 * 文脈は書くときと読むときで同じにする（行の鍵は主キー）.
 */
object Secrets {

  /** salt（変えると保存済みの値を開けなくなる）. */
  val Salt: String = "sruru-secret-box:"

  def box(secret: String, previous: List[String]): SecretBox = new SecretBox(secret, Salt, previous)

  /** 認証アプリ（TOTP）の鍵. */
  def totp(id: UUID): String = SecretBox.context("mfa_totp", "secret_enc", id)

  /** 署名鍵の秘密鍵（行の鍵は kid）. */
  def signingKey(kid: String): String = SecretBox.context("signing_keys", "private_enc", kid)

  /** 外部の IdP のクライアントシークレット. */
  def clientSecret(id: UUID): String = SecretBox.context("federation_providers", "client_secret_enc", id)

  /** 外部の IdP のディレクトリの同期の設定（JSON. サービスアカウントの鍵などを含む）. */
  def syncConfig(id: UUID): String = SecretBox.context("federation_providers", "sync_config_enc", id)

  /** 最初の管理者を作るためのトークン（settings['setup'] の enc）. */
  val setup: String = SecretBox.context("settings", "value", "setup")

  /** 列の中身がそのまま暗号文の列. */
  val columns: List[SecretRewrap.Column] = List(
    SecretRewrap.Column("mfa_totp", "secret_enc"),
    SecretRewrap.Column("signing_keys", "private_enc", List("kid")),
    SecretRewrap.Column("federation_providers", "client_secret_enc"),
    SecretRewrap.Column("federation_providers", "sync_config_enc")
  )

  /**
   * 前の形式・前の鍵の値を、今の鍵の v2 に書き直す（起動のときに裏で 1 回. JobLock で 1 台だけ）.
   * settings['setup'].enc（JSON の中の暗号文）は、lib の書き直しと同じロックの名前で書き直す.
   */
  def rewrap(xa: Transactor[IO], lock: JobLock, box: SecretBox, settings: SettingsStore): IO[Unit] =
    SecretRewrap.run(xa, lock, box)(columns) *>
      lock.exclusive("secret-rewrap", 30.minutes)(rewrapSetup(box, settings))
        .handleErrorWith(e => Log.report(LibErrorCode.SecretRewrapFailed, e.toString, e))

  /** settings['setup'].enc を書き直す. 読んだあとに変わっていたら触らない. */
  private def rewrapSetup(box: SecretBox, settings: SettingsStore): IO[Unit] =
    settings.get("setup").flatMap(_.traverse_ { j =>
      j.hcursor.get[String]("enc").toOption.filter(e => e.nonEmpty && box.needsRewrite(e)).traverse_ { enc =>
        box.rewrite(enc, setup) match {
          case Some(v) => settings.replace("setup", j, j.deepMerge(Json.obj("enc" -> v.asJson))).void
          case None => Log.report(LibErrorCode.SecretUnreadable, "settings.setup")
        }
      }
    })
}
