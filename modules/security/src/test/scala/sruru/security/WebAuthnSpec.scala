package sruru.security

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.interfaces.{ECPublicKey, EdECPublicKey}
import java.security.{KeyPair, KeyPairGenerator, PrivateKey, Signature}

/** パスキーの登録と照合. 認証器の動きをテストの中で再現する（鍵を作り、authenticatorData に署名する）. */
class WebAuthnSpec extends munit.FunSuite {

  private val rpId = "auth.example.com"
  private val origin = "https://auth.example.com"

  // ---------------------------------------------------------------- CBOR の書き出し（テスト用の最小限）

  private def head(major: Int, n: Long): Array[Byte] =
    if n < 24 then Array(((major << 5) | n.toInt).toByte)
    else if n < 256 then Array(((major << 5) | 24).toByte, n.toByte)
    else Array(((major << 5) | 25).toByte, (n >> 8).toByte, n.toByte)

  private def enc(v: Any): Array[Byte] = v match {
    case n: Int => if n >= 0 then head(0, n.toLong) else head(1, -1L - n)
    case b: Array[Byte] => head(2, b.length.toLong) ++ b
    case s: String =>
      val b = s.getBytes(StandardCharsets.UTF_8)
      head(3, b.length.toLong) ++ b
    case m: List[(Any, Any)] @unchecked => head(5, m.size.toLong) ++ m.flatMap((k, x) => enc(k) ++ enc(x))
    case other => sys.error(s"未対応: $other")
  }

  private def unsigned(b: BigInt, len: Int): Array[Byte] = {
    val raw = b.toByteArray.dropWhile(_ == 0)
    Array.fill[Byte](len - raw.length)(0) ++ raw
  }

  // ---------------------------------------------------------------- 認証器

  private final case class Key(pair: KeyPair, cose: Array[Byte], alg: String)

  private def es256(): Key = {
    val g = KeyPairGenerator.getInstance("EC")
    g.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"))
    val kp = g.generateKeyPair()
    val w = kp.getPublic.asInstanceOf[ECPublicKey].getW
    val cose = enc(List(1 -> 2, 3 -> -7, -1 -> 1, -2 -> unsigned(w.getAffineX, 32), -3 -> unsigned(w.getAffineY, 32)))
    Key(kp, cose, "SHA256withECDSA")
  }

  private def ed25519(): Key = {
    val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val x = kp.getPublic.getEncoded.takeRight(32) // X.509 の形の末尾 32 バイトが公開鍵
    assert(kp.getPublic.isInstanceOf[EdECPublicKey])
    Key(kp, enc(List(1 -> 1, 3 -> -8, -1 -> 6, -2 -> x)), "Ed25519")
  }

  /** ML-DSA-65（COSE の AKP. 公開鍵そのものは -1. X.509 の形の末尾 1952 バイト）. */
  private def mlDsa65(): Key = {
    val kp = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair()
    Key(kp, enc(List(1 -> 7, 3 -> -49, -1 -> kp.getPublic.getEncoded.takeRight(1952))), "ML-DSA")
  }

  private def clientData(kind: String, challenge: Array[Byte], o: String = origin): Array[Byte] =
    s"""{"type":"$kind","challenge":"${Crypto.b64url.encodeToString(challenge)}","origin":"$o","crossOrigin":false}"""
      .getBytes(StandardCharsets.UTF_8)

  private def authData(rp: String,
                       flags: Int,
                       count: Int,
                       attested: Option[(Array[Byte], Array[Byte])]): Array[Byte] = {
    val base = Crypto.sha256(rp) ++ Array(flags.toByte) ++ ByteBuffer.allocate(4).putInt(count).array()
    attested.fold(base) { (id, cose) =>
      base ++ new Array[Byte](16) ++ Array((id.length >> 8).toByte, id.length.toByte) ++ id ++ cose
    }
  }

  private def register(k: Key, challenge: Array[Byte], rp: String = rpId, flags: Int = 0x45, o: String = origin) = {
    val id = Crypto.randomBytes(32)
    val att = enc(List(
      "fmt" -> "none",
      "attStmt" -> List.empty[(Any, Any)],
      "authData" -> authData(rp, flags, 0, Some(id -> k.cose))
    ))
    (id, WebAuthn.verifyRegistration(clientData("webauthn.create", challenge, o), att, challenge, origin, rpId))
  }

  private def sign(priv: PrivateKey, alg: String, data: Array[Byte]): Array[Byte] = {
    val s = Signature.getInstance(alg)
    s.initSign(priv)
    s.update(data)
    s.sign()
  }

  private def assertion(k: Key,
                        challenge: Array[Byte],
                        count: Int,
                        flags: Int = 0x05,
                        stored: Long = 0,
                        uv: Boolean = true,
                        tamper: Boolean = false) = {
    val cd = clientData("webauthn.get", challenge)
    val ad = authData(rpId, flags, count, None)
    val sig = sign(k.pair.getPrivate, k.alg, ad ++ Crypto.sha256(cd))
    if (tamper) sig(sig.length - 1) = (sig.last ^ 1).toByte
    WebAuthn.verifyAssertion(cd, ad, sig, challenge, origin, rpId, k.cose, stored, uv)
  }

  // ---------------------------------------------------------------- 登録

  test("登録: ES256 の資格情報を受け付け、公開鍵・方式・ID を返す") {
    val k = es256()
    val ch = Crypto.randomBytes(32)
    val (id, r) = register(k, ch)
    val reg = r.fold(e => fail(e), identity)
    assertEquals(reg.alg, -7)
    assert(reg.credentialId.sameElements(id))
    assert(reg.publicKey.sameElements(k.cose))
  }

  test("登録: オリジン・RP ID・チャレンジが違う、本人の確認がないものは断る") {
    val k = es256()
    val ch = Crypto.randomBytes(32)
    assert(register(k, ch, o = "https://evil.example.com")._2.isLeft)
    assert(register(k, ch, rp = "evil.example.com")._2.isLeft)
    assert(register(k, ch, flags = 0x41)._2.isLeft) // UV なし
    val id = Crypto.randomBytes(32)
    val att = enc(List(
      "fmt" -> "none",
      "attStmt" -> List.empty[(Any, Any)],
      "authData" -> authData(rpId, 0x45, 0, Some(id -> k.cose))
    ))
    assert(WebAuthn.verifyRegistration(
      clientData("webauthn.create", ch),
      att,
      Crypto.randomBytes(32),
      origin,
      rpId
    ).isLeft)
    // type が get のもの（照合の結果を登録に使い回す）も断る
    assert(WebAuthn.verifyRegistration(clientData("webauthn.get", ch), att, ch, origin, rpId).isLeft)
  }

  // ---------------------------------------------------------------- 照合

  test("照合: 正しい署名を受け付け、署名の回数と本人の確認を返す") {
    val k = es256()
    val ch = Crypto.randomBytes(32)
    assertEquals(assertion(k, ch, 5, stored = 4), Right(WebAuthn.Asserted(5, true)))
    // 回数を数えない認証器（いつも 0）も受け付ける
    assertEquals(assertion(k, ch, 0, stored = 0), Right(WebAuthn.Asserted(0, true)))
    // 2段階認証として使うときは、本人の確認がなくてもよい
    assertEquals(assertion(k, ch, 0, flags = 0x01, uv = false), Right(WebAuthn.Asserted(0, false)))
  }

  test("照合: 署名の改ざん・回数が増えない・本人の確認がない・違うチャレンジは断る") {
    val k = es256()
    val ch = Crypto.randomBytes(32)
    assert(assertion(k, ch, 6, stored = 5, tamper = true).isLeft)
    assert(assertion(k, ch, 5, stored = 5).isLeft)
    assert(assertion(k, ch, 3, flags = 0x01).isLeft) // UV が必須なのに無い
    val cd = clientData("webauthn.get", ch)
    val ad = authData(rpId, 0x05, 1, None)
    val sig = sign(k.pair.getPrivate, k.alg, ad ++ Crypto.sha256(cd))
    assert(WebAuthn.verifyAssertion(cd, ad, sig, Crypto.randomBytes(32), origin, rpId, k.cose, 0, true).isLeft)
    // 別の鍵の公開鍵では通らない
    assert(WebAuthn.verifyAssertion(cd, ad, sig, ch, origin, rpId, es256().cose, 0, true).isLeft)
  }

  test("照合: Ed25519 の資格情報") {
    val k = ed25519()
    val ch = Crypto.randomBytes(32)
    assertEquals(register(k, ch)._2.map(_.alg), Right(-8))
    assertEquals(assertion(k, ch, 1), Right(WebAuthn.Asserted(1, true)))
  }

  test("照合: ML-DSA-65 の資格情報（量子耐性. 対応する認証器が出たら使える）") {
    val k = mlDsa65()
    val ch = Crypto.randomBytes(32)
    assertEquals(register(k, ch)._2.map(_.alg), Right(-49))
    assertEquals(assertion(k, ch, 1), Right(WebAuthn.Asserted(1, true)))
    assert(assertion(k, ch, 2, tamper = true).isLeft)
  }

  test("CBOR: 余分なデータ・長さ不定・途中で終わるものは断る") {
    assert(Cbor.decode(enc("a") ++ Array[Byte](0)).isLeft)
    assert(Cbor.decode(Array(0x5f.toByte)).isLeft)
    assert(Cbor.decode(Array(0x58.toByte, 10, 1, 2)).isLeft)
    assertEquals(Cbor.decode(enc(List(1 -> "x", -2 -> 3))), Right(Map(1L -> "x", -2L -> 3L)))
  }
}
