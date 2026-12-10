package sruru.web

import io.circe.Json
import org.scalajs.dom

import scala.concurrent.Future
import scala.scalajs.concurrent.JSExecutionContext.Implicits.queue
import scala.scalajs.js
import scala.scalajs.js.typedarray.{ArrayBuffer, Uint8Array}

/**
 * ブラウザのパスキー（navigator.credentials）を呼ぶ. サーバーとはバイト列を base64url の文字列でやり取りする
 * （要求の challenge・user.id・資格情報の id をバイト列に直して渡し、結果のバイト列を base64url にして返す）.
 */
object WebAuthnJs {

  /** このブラウザでパスキーを使えるか. */
  def supported: Boolean =
    !js.isUndefined(dom.window.asInstanceOf[js.Dynamic].PublicKeyCredential) &&
      !js.isUndefined(dom.window.navigator.asInstanceOf[js.Dynamic].credentials)

  private def toBuffer(s: String): ArrayBuffer = {
    val b64 = s.replace('-', '+').replace('_', '/') + "=" * ((4 - s.length % 4) % 4)
    val bin = dom.window.atob(b64)
    val a = new Uint8Array(bin.length)
    (0 until bin.length).foreach(i => a(i) = bin.charAt(i).toShort)
    a.buffer
  }

  private def toB64(buf: js.Any): String =
    if (buf == null || js.isUndefined(buf)) ""
    else {
      val a = new Uint8Array(buf.asInstanceOf[ArrayBuffer])
      val bin = (0 until a.length).map(i => a(i).toChar).mkString
      dom.window.btoa(bin).replace('+', '-').replace('/', '_').replaceAll("=+$", "")
    }

  /** 資格情報の一覧（{type, id}）の id をバイト列にする. */
  private def ids(list: js.Dynamic): Unit =
    if (!js.isUndefined(list) && list != null)
      list.asInstanceOf[js.Array[js.Dynamic]].foreach(d => d.id = toBuffer(d.id.asInstanceOf[String]))

  private def credentials = dom.window.navigator.asInstanceOf[js.Dynamic].credentials

  /** 取り消し・時間切れのときの説明. */
  private def explain(e: Throwable): Throwable = e match {
    case js.JavaScriptException(err) =>
      val name = err.asInstanceOf[js.Dynamic].name.asInstanceOf[js.UndefOr[String]].getOrElse("")
      name match {
        case "NotAllowedError" => new Exception("パスキーの操作が取り消されたか、時間が切れました")
        case "InvalidStateError" => new Exception("この端末のパスキーは登録済みです")
        case "SecurityError" => new Exception("このページではパスキーを使えません（https で開いてください）")
        case _ => new Exception("パスキーを使えませんでした")
      }
    case other => other
  }

  /** 登録（navigator.credentials.create）. 結果は登録の API にそのまま送る形. */
  def create(publicKey: Json): Future[Json] = {
    val pk = js.JSON.parse(publicKey.noSpaces)
    pk.challenge = toBuffer(pk.challenge.asInstanceOf[String])
    pk.user.id = toBuffer(pk.user.id.asInstanceOf[String])
    ids(pk.excludeCredentials)
    credentials.create(js.Dynamic.literal(publicKey = pk)).asInstanceOf[js.Promise[js.Dynamic]].toFuture
      .recoverWith { case e => Future.failed(explain(e)) }
      .map { c =>
        val r = c.response
        val transports =
          if (js.isUndefined(r.getTransports)) Json.arr()
          else Json.fromValues(r.getTransports().asInstanceOf[js.Array[String]].toList.map(Json.fromString))
        Json.obj(
          "type" -> Json.fromString("public-key"),
          "id" -> Json.fromString(c.id.asInstanceOf[String]),
          "rawId" -> Json.fromString(toB64(c.rawId)),
          "response" -> Json.obj(
            "clientDataJSON" -> Json.fromString(toB64(r.clientDataJSON)),
            "attestationObject" -> Json.fromString(toB64(r.attestationObject)),
            "transports" -> transports
          )
        )
      }
  }

  /** 照合（navigator.credentials.get）. 結果はログインの API にそのまま送る形. */
  def get(publicKey: Json): Future[Json] = {
    val pk = js.JSON.parse(publicKey.noSpaces)
    pk.challenge = toBuffer(pk.challenge.asInstanceOf[String])
    ids(pk.allowCredentials)
    credentials.get(js.Dynamic.literal(publicKey = pk)).asInstanceOf[js.Promise[js.Dynamic]].toFuture
      .recoverWith { case e => Future.failed(explain(e)) }
      .map { c =>
        val r = c.response
        val handle = toB64(r.userHandle)
        Json.obj(
          "type" -> Json.fromString("public-key"),
          "id" -> Json.fromString(c.id.asInstanceOf[String]),
          "rawId" -> Json.fromString(toB64(c.rawId)),
          "response" -> Json.obj(
            "clientDataJSON" -> Json.fromString(toB64(r.clientDataJSON)),
            "authenticatorData" -> Json.fromString(toB64(r.authenticatorData)),
            "signature" -> Json.fromString(toB64(r.signature)),
            "userHandle" -> (if (handle.isEmpty) Json.Null else Json.fromString(handle))
          )
        )
      }
  }
}
