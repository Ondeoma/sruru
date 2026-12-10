package sruru.api

import cats.effect.*
import io.circe.Json
import io.circe.syntax.*
import sruru.security.{Crypto, WebAuthn}

import java.net.URI
import java.nio.ByteBuffer
import java.util.UUID
import scala.util.Try

/**
 * パスキー（WebAuthn）の要求の組み立てと、ブラウザの結果の読み取り. RP ID はこの要求のホスト名（ポートは除く）で、
 * ホスト名ごとに別に登録する（id.example.com で登録したものは id.example.net では使えない）. オリジンはそのホスト名の公開 URL.
 */
object Passkeys {
  val Timeout = 300000
  val ChallengeSeconds = 300L

  /** RP（ホスト名）とオリジン. */
  final case class Rp(id: String, origin: String)

  /** ブラウザが送るオリジンに合わせ、既定のポート（https の 443・http の 80）は省く. */
  def rp(cfg: ApiConfig): IO[Rp] = cfg.url.flatMap { u =>
    val uri = URI.create(u)
    Option(uri.getHost).map(_.toLowerCase) match {
      case None => IO.raiseError(new IllegalStateException(s"公開 URL にホスト名がありません: $u"))
      case Some(host) =>
        val scheme = uri.getScheme.toLowerCase
        val default = (scheme == "https" && uri.getPort == 443) || (scheme == "http" && uri.getPort == 80)
        val port = if uri.getPort < 0 || default then "" else s":${uri.getPort}"
        IO.pure(Rp(host, s"$scheme://$host$port"))
    }
  }

  private def b64(b: Array[Byte]): Json = Crypto.b64url.encodeToString(b).asJson

  /** WebAuthn のユーザーの ID（ユーザーの UUID の 16 バイト. 名前やメールアドレスは入れない）. */
  def userHandle(id: UUID): Array[Byte] =
    ByteBuffer.allocate(16).putLong(id.getMostSignificantBits).putLong(id.getLeastSignificantBits).array()

  private def descriptors(ids: List[Array[Byte]]): Json =
    ids.map(id => Json.obj("type" -> "public-key".asJson, "id" -> b64(id))).asJson

  /** 登録の要求（どの端末でも使えるよう、端末に保存する資格情報（discoverable）と、本人の確認を求める）. */
  def creation(rp: Rp,
               rpName: String,
               userId: UUID,
               username: String,
               name: String,
               challenge: Array[Byte],
               exclude: List[Array[Byte]]): Json =
    Json.obj(
      "rp" -> Json.obj("id" -> rp.id.asJson, "name" -> rpName.asJson),
      "user" -> Json.obj("id" -> b64(userHandle(userId)), "name" -> username.asJson, "displayName" -> name.asJson),
      "challenge" -> b64(challenge),
      "pubKeyCredParams" ->
        WebAuthn.Algorithms.map(a => Json.obj("type" -> "public-key".asJson, "alg" -> a.asJson)).asJson,
      "timeout" -> Timeout.asJson,
      "excludeCredentials" -> descriptors(exclude),
      "authenticatorSelection" -> Json.obj(
        "residentKey" -> "required".asJson,
        "requireResidentKey" -> true.asJson,
        "userVerification" -> "required".asJson
      ),
      "attestation" -> "none".asJson
    )

  /** 照合の要求. allow が空なら、端末に保存した資格情報から選ばせる（パスワードなしのログイン）. */
  def request(rp: Rp, challenge: Array[Byte], allow: List[Array[Byte]], requireUv: Boolean): Json =
    Json.obj(
      "challenge" -> b64(challenge),
      "rpId" -> rp.id.asJson,
      "timeout" -> Timeout.asJson,
      "userVerification" -> (if requireUv then "required" else "preferred").asJson,
      "allowCredentials" -> descriptors(allow)
    )

  /** ブラウザから受け取った資格情報（navigator.credentials の結果. バイト列は base64url）. */
  final case class Credential(rawId: Array[Byte],
                              clientDataJson: Array[Byte],
                              attestationObject: Option[Array[Byte]],
                              authenticatorData: Option[Array[Byte]],
                              signature: Option[Array[Byte]],
                              userHandle: Option[Array[Byte]])

  def parse(j: Json): Either[String, Credential] = {
    val c = j.hcursor
    val r = c.downField("response")
    def bytes(s: String): Either[String, Array[Byte]] =
      Try(Crypto.b64urlDec.decode(s)).toEither.left.map(_ => "base64url を読めません")
    def opt(v: Option[String]) =
      v.filter(_.nonEmpty).fold[Either[String, Option[Array[Byte]]]](Right(None))(s => bytes(s).map(Some(_)))
    for {
      _ <- Either.cond(c.get[String]("type").contains("public-key"), (), "資格情報の種類が違います")
      raw <- c.get[String]("rawId").left.map(_ => "rawId がありません").flatMap(bytes)
      cd <- r.get[String]("clientDataJSON").left.map(_ => "clientDataJSON がありません").flatMap(bytes)
      att <- opt(r.get[String]("attestationObject").toOption)
      ad <- opt(r.get[String]("authenticatorData").toOption)
      sig <- opt(r.get[String]("signature").toOption)
      uh <- opt(r.get[Option[String]]("userHandle").toOption.flatten)
    } yield Credential(raw, cd, att, ad, sig, uh)
  }
}
