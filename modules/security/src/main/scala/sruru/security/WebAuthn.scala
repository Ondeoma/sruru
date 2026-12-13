package sruru.security

import io.circe.parser.parse

import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.spec.{
  ECGenParameterSpec, ECParameterSpec, ECPoint, ECPublicKeySpec, RSAPublicKeySpec, X509EncodedKeySpec
}
import java.security.{AlgorithmParameters, KeyFactory, PublicKey, Signature}
import scala.util.Try

/**
 * パスキー（WebAuthn Level 2）の登録と照合. 構成証明（attestation）は求めない（"none"）ので、登録では
 * clientDataJSON・認証器のデータ・公開鍵の形だけを確かめる. 照合では署名と、RP ID・オリジン・チャレンジ・フラグを確かめる.
 * 使える署名の方式は ES256（-7）・EdDSA（-8. Ed25519）・RS256（-257）と、量子耐性の ML-DSA-44/65/87（-48・-49・-50. 鍵は COSE の AKP）.
 * ML-DSA は対応する認証器が出たら使えるように、一覧の末尾に置く（認証器は一覧の前から選ぶ）.
 */
object WebAuthn {
  val Algorithms: List[Int] = List(-7, -8, -257, -49, -48, -50)

  /** COSE の ML-DSA の方式（alg の番号 → JOSE の名前）. */
  private val MlDsa: Map[Long, String] = Map(-48L -> "ML-DSA-44", -49L -> "ML-DSA-65", -50L -> "ML-DSA-87")

  private val FlagUp = 0x01
  private val FlagUv = 0x04
  private val FlagBe = 0x08
  private val FlagAt = 0x40

  /** 登録できた資格情報. publicKey は COSE の形のまま保存する. */
  final case class Registered(credentialId: Array[Byte],
                              publicKey: Array[Byte],
                              alg: Int,
                              signCount: Long,
                              backup: Boolean)

  /** 照合の結果（新しい署名の回数・本人の確認をしたか）. */
  final case class Asserted(signCount: Long, userVerified: Boolean)

  private final case class AuthData(rpIdHash: Array[Byte],
                                    flags: Int,
                                    signCount: Long,
                                    credentialId: Option[Array[Byte]],
                                    publicKey: Option[Array[Byte]]) {
    def has(f: Int): Boolean = (flags & f) != 0
  }

  // ------------------------------------------------------------------ 登録

  /**
   * navigator.credentials.create() の結果を確かめる. requireUv: 本人の確認（生体認証・PIN）を必須にする
   * （パスワードなしのログインに使うので、登録では必須にする）.
   */
  def verifyRegistration(clientDataJson: Array[Byte],
                         attestationObject: Array[Byte],
                         challenge: Array[Byte],
                         origin: String,
                         rpId: String,
                         requireUv: Boolean = true): Either[String, Registered] =
    for {
      _ <- checkClientData(clientDataJson, "webauthn.create", challenge, origin)
      att <- Cbor.decode(attestationObject).flatMap {
        case m: Map[?, ?] => Right(m.asInstanceOf[Map[Any, Any]])
        case _ => Left("attestationObject の形が正しくありません")
      }
      raw <- att.get("authData") match {
        case Some(b: Array[Byte]) => Right(b)
        case _ => Left("authData がありません")
      }
      ad <- authData(raw, attested = true)
      _ <- checkAuthData(ad, rpId, requireUv)
      credId <- ad.credentialId.toRight("資格情報の ID がありません")
      _ <- Either.cond(credId.length >= 16 && credId.length <= 1023, (), "資格情報の ID の長さが正しくありません")
      cose <- ad.publicKey.toRight("公開鍵がありません")
      alg <- coseAlg(cose)
      _ <- publicKey(cose).map(_ => ())
    } yield Registered(credId, cose, alg, ad.signCount, ad.has(FlagBe))

  // ------------------------------------------------------------------ 照合

  /**
   * navigator.credentials.get() の結果を確かめる. storedCount: 保存してある署名の回数
   * （両方 0 でなく、増えていなければ、複製された認証器のおそれがあるので断る）.
   */
  def verifyAssertion(clientDataJson: Array[Byte],
                      authenticatorData: Array[Byte],
                      signature: Array[Byte],
                      challenge: Array[Byte],
                      origin: String,
                      rpId: String,
                      publicKeyCose: Array[Byte],
                      storedCount: Long,
                      requireUv: Boolean): Either[String, Asserted] =
    for {
      _ <- checkClientData(clientDataJson, "webauthn.get", challenge, origin)
      ad <- authData(authenticatorData, attested = false)
      _ <- checkAuthData(ad, rpId, requireUv)
      key <- publicKey(publicKeyCose)
      alg <- coseAlg(publicKeyCose)
      signed = authenticatorData ++ Crypto.sha256(clientDataJson)
      ok <- verifySignature(alg, key, signed, signature)
      _ <- Either.cond(ok, (), "署名が正しくありません")
      _ <- Either.cond(
        ad.signCount == 0 && storedCount == 0 || ad.signCount > storedCount,
        (),
        "署名の回数が増えていません（認証器が複製されたおそれがあります）"
      )
    } yield Asserted(ad.signCount, ad.has(FlagUv))

  // ------------------------------------------------------------------ 共通

  private def checkClientData(json: Array[Byte], kind: String, challenge: Array[Byte], origin: String)
    : Either[String, Unit] =
    for {
      j <- parse(new String(json, java.nio.charset.StandardCharsets.UTF_8)).left.map(_ => "clientDataJSON を読めません")
      c = j.hcursor
      t <- c.get[String]("type").left.map(_ => "clientDataJSON の type がありません")
      _ <- Either.cond(t == kind, (), "clientDataJSON の type が違います")
      ch <- c.get[String]("challenge").left.map(_ => "チャレンジがありません")
      got <- Try(Crypto.b64urlDec.decode(ch)).toEither.left.map(_ => "チャレンジを読めません")
      _ <- Either.cond(Crypto.constantTimeEquals(got, challenge), (), "チャレンジが違います")
      o <- c.get[String]("origin").left.map(_ => "オリジンがありません")
      _ <- Either.cond(o == origin, (), s"オリジンが違います（${o.take(100)}）")
      _ <- Either.cond(!c.get[Boolean]("crossOrigin").getOrElse(false), (), "ほかのオリジンからの要求は受け付けません")
    } yield ()

  private def checkAuthData(ad: AuthData, rpId: String, requireUv: Boolean): Either[String, Unit] =
    for {
      _ <- Either.cond(Crypto.constantTimeEquals(ad.rpIdHash, Crypto.sha256(rpId)), (), "RP ID が違います")
      _ <- Either.cond(ad.has(FlagUp), (), "利用者の操作が確認できません")
      _ <- Either.cond(!requireUv || ad.has(FlagUv), (), "本人の確認（生体認証・PIN）が済んでいません")
    } yield ()

  private def authData(b: Array[Byte], attested: Boolean): Either[String, AuthData] =
    if b.length < 37 then Left("authenticatorData が短すぎます")
    else {
      val flags = b(32) & 0xff
      val count = ByteBuffer.wrap(b, 33, 4).getInt & 0xffffffffL
      val base = AuthData(b.take(32), flags, count, None, None)
      if !attested then Right(base)
      else if (flags & FlagAt) == 0 then Left("資格情報のデータがありません")
      else if b.length < 55 then Left("資格情報のデータが短すぎます")
      else {
        val len = ((b(53) & 0xff) << 8) | (b(54) & 0xff)
        val idEnd = 55 + len
        if b.length <= idEnd then Left("資格情報のデータが短すぎます")
        else
          // 公開鍵（COSE）の後ろに拡張（CBOR）が続くことがある
          Cbor.decodeFirst(b, idEnd).map((_, keyEnd) =>
            base.copy(credentialId = Some(b.slice(55, idEnd)), publicKey = Some(b.slice(idEnd, keyEnd)))
          )
      }
    }

  private def coseMap(cose: Array[Byte]): Either[String, Map[Any, Any]] =
    Cbor.decode(cose).flatMap {
      case m: Map[?, ?] => Right(m.asInstanceOf[Map[Any, Any]])
      case _ => Left("公開鍵の形が正しくありません")
    }

  private def coseAlg(cose: Array[Byte]): Either[String, Int] =
    coseMap(cose).flatMap(_.get(3L) match {
      case Some(a: Long) if a.isValidInt && Algorithms.contains(a.toInt) => Right(a.toInt)
      case _ => Left("対応していない署名の方式です")
    })

  private lazy val p256: ECParameterSpec = {
    val p = AlgorithmParameters.getInstance("EC")
    p.init(new ECGenParameterSpec("secp256r1"))
    p.getParameterSpec(classOf[ECParameterSpec])
  }

  // Ed25519 の公開鍵を X.509（SubjectPublicKeyInfo）の形にするときの先頭
  private val Ed25519Prefix: Array[Byte] = Array(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
    .map(_.toByte)

  /** COSE の公開鍵を Java の公開鍵にする. */
  def publicKey(cose: Array[Byte]): Either[String, PublicKey] =
    coseMap(cose).flatMap { m =>
      def bytes(k: Long): Option[Array[Byte]] = m.get(k).collect { case b: Array[Byte] => b }
      Try {
        (m.get(1L), m.get(3L)) match {
          // EC2・P-256・ES256
          case (Some(2L), Some(-7L)) if m.get(-1L).contains(1L) =>
            (bytes(-2L), bytes(-3L)) match {
              case (Some(x), Some(y)) if x.length == 32 && y.length == 32 =>
                val pt = new ECPoint(new BigInteger(1, x), new BigInteger(1, y))
                Right(KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(pt, p256)))
              case _ => Left("EC の公開鍵が正しくありません")
            }
          // OKP・Ed25519・EdDSA
          case (Some(1L), Some(-8L)) if m.get(-1L).contains(6L) =>
            bytes(-2L).filter(_.length == 32) match {
              case Some(x) =>
                Right(KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Ed25519Prefix ++ x)))
              case None => Left("Ed25519 の公開鍵が正しくありません")
            }
          // RSA・RS256（2048 ビット以上）
          case (Some(3L), Some(-257L)) =>
            (bytes(-1L), bytes(-2L)) match {
              case (Some(n), Some(e)) if n.length >= 256 =>
                Right(KeyFactory.getInstance("RSA").generatePublic(
                  new RSAPublicKeySpec(new BigInteger(1, n), new BigInteger(1, e))
                ))
              case _ => Left("RSA の公開鍵が正しくありません")
            }
          // AKP・ML-DSA（公開鍵そのものは -1）. JWK の形にして sbirds-lib の Jose で読む
          case (Some(7L), Some(a: Long)) if MlDsa.contains(a) =>
            bytes(-1L) match {
              case Some(pub) =>
                sbirds.auth.Jose.publicKey(io.circe.Json.obj(
                  "kty" -> io.circe.Json.fromString("AKP"),
                  "alg" -> io.circe.Json.fromString(MlDsa(a)),
                  "pub" -> io.circe.Json.fromString(java.util.Base64.getUrlEncoder.withoutPadding.encodeToString(pub))
                ))
              case None => Left("ML-DSA の公開鍵が正しくありません")
            }
          case _ => Left("対応していない公開鍵の形です")
        }
      }.toEither.left.map(_ => "公開鍵を読めません").flatten
    }

  private def verifySignature(alg: Int, key: PublicKey, data: Array[Byte], sig: Array[Byte]): Either[String, Boolean] =
    Try {
      val name = alg match {
        case -7 => "SHA256withECDSA" // 署名は ASN.1（DER）の形
        case -8 => "Ed25519"
        case -48 | -49 | -50 => "ML-DSA"
        case _ => "SHA256withRSA"
      }
      val s = Signature.getInstance(name)
      s.initVerify(key)
      s.update(data)
      s.verify(sig)
    }.toEither.left.map(_ => "署名を確かめられません")
}
