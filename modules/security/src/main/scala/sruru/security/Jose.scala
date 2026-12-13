package sruru.security

import cats.syntax.all.*
import io.circe.Json
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.{JcaX509CertificateConverter, JcaX509v3CertificateBuilder}
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import sbirds.auth.{Jose as Lib, JwsAlg}

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.*
import java.security.cert.{CertificateFactory, X509Certificate}
import java.time.Instant
import java.util.{Base64, Date}

/** 署名鍵（秘密鍵は PKCS#8 の DER を base64 にして保存する）. alg は sbirds-lib の JwsAlg の名前. */
final case class SigningKey(kid: String,
                            alg: String,
                            privateKey: PrivateKey,
                            publicKey: PublicKey,
                            cert: Option[X509Certificate]) {
  def jwk: Json = Jose.publicJwk(kid, alg, publicKey)
}

/**
 * IdP の署名鍵と JWS. 署名・検証・JWK の読み書きは sbirds-lib の Jose（方式の一覧 JwsAlg. ML-DSA を含む）に任せ、
 * ここには鍵の名前（kid）と証明書（SAML・クライアント証明書）の扱いを置く.
 */
object Jose {

  /** IdP が署名に使える方式（鍵を用意する方式. sbirds のクライアントは ML-DSA-65 に切り替えられる）. */
  val SigningAlgs: List[String] = List("RS256", "ES256", JwsAlg.MlDsa65.name)

  private def algOf(alg: String): JwsAlg =
    JwsAlg.parse(alg).getOrElse(throw new IllegalArgumentException(s"対応していない署名の方式です: $alg"))

  // ------------------------------------------------------------------ 鍵

  def generate(alg: String): KeyPair = Lib.generate(algOf(alg))

  def newKid(): String = Crypto.randomToken(12)

  def publicJwk(kid: String, alg: String, pk: PublicKey): Json = Lib.publicJwk(kid, algOf(alg), pk)

  def publicKey(jwk: Json): Either[String, PublicKey] = Lib.publicKey(jwk)

  def encodePrivate(k: PrivateKey): String = Lib.encodePrivate(k)

  def decodePrivate(alg: String, s: String): PrivateKey = Lib.decodePrivate(algOf(alg), s)

  /** SAML のメタデータに載せる自己署名証明書（10年）. */
  def selfSignedCert(kp: KeyPair, cn: String): X509Certificate = {
    val now = Instant.now()
    val name = new X500Name(s"CN=$cn")
    val alg = if kp.getPrivate.getAlgorithm == "EC" then "SHA256withECDSA" else "SHA256withRSA"
    val b = new JcaX509v3CertificateBuilder(
      name,
      new BigInteger(64, new SecureRandom()),
      Date.from(now.minusSeconds(3600)),
      Date.from(now.plusSeconds(3650L * 86400)),
      name,
      kp.getPublic
    )
    new JcaX509CertificateConverter().getCertificate(b.build(new JcaContentSignerBuilder(alg).build(kp.getPrivate)))
  }

  def certPem(c: X509Certificate): String =
    "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".getBytes).encodeToString(c.getEncoded) +
      "\n-----END CERTIFICATE-----\n"

  /** PEM（複数可）の証明書. */
  def parseCerts(pem: String): Either[String, List[X509Certificate]] =
    Either.catchNonFatal {
      val cf = CertificateFactory.getInstance("X.509")
      import scala.jdk.CollectionConverters.*
      cf.generateCertificates(
        new java.io.ByteArrayInputStream(pem.trim.getBytes(StandardCharsets.US_ASCII))
      ).asScala.toList
        .collect { case c: X509Certificate => c }
    }.leftMap(e => s"証明書を読めません: ${e.getMessage}").flatMap(l => if l.isEmpty then Left("証明書がありません") else Right(l))

  /** 証明書の本体（BEGIN/END を除いた base64。SAML のメタデータ用）. */
  def certBase64(c: X509Certificate): String = Base64.getEncoder.encodeToString(c.getEncoded)

  // ------------------------------------------------------------------ JWS

  /** JWT に署名する（typ は既定で JWT. アクセストークンは at+jwt）. */
  def sign(key: SigningKey, claims: Json, typ: String = "JWT"): String =
    Lib.sign(algOf(key.alg), key.kid, key.privateKey, claims, typ)

  def header(jwt: String): Either[String, Json] = Lib.header(jwt)
  def claims(jwt: String): Either[String, Json] = Lib.claims(jwt)

  /** 署名を検証して中身を返す（none・HS*・一覧に無い方式は受け付けない）. */
  def verify(jwt: String, keys: List[Json]): Either[String, Json] = Lib.verify(jwt, keys)

  /** 公開鍵で検証する（SAML の SP の証明書・外部の鍵）. 方式は header の alg. */
  def verifyWith(jwt: String, pk: PublicKey): Either[String, Json] = Lib.verifyWith(jwt, pk)
}
