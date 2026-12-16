package sruru.api

import cats.effect.*
import cats.syntax.all.*
import io.circe.Json
import io.circe.syntax.*
import sruru.core.ErrorCode
import sruru.db.*
import sruru.security.*
import sbirds.auth.SecretBox

import java.time.Instant

/**
 * 署名鍵（RS256・ES256・ML-DSA-65. Jose.SigningAlgs）. DB に暗号化して保存し、各ノードは1分ごとに読み直す（鍵の入れ替えをほかのノードにも反映する）.
 * クライアントごとの署名の方式（signingAlg）の鍵で署名する. sbirds のクライアントは ML-DSA-65（量子耐性）に切り替えられる.
 */
final class KeyService(store: TokenStore,
                       box: SecretBox,
                       cache: Ref[IO, Option[(Long, List[(StoredKey, SigningKey)])]],
                       cn: String) {

  private def generate(alg: String): StoredKey = {
    val kp = Jose.generate(alg)
    val kid = Jose.newKid()
    val cert = Option.when(alg == "RS256")(Jose.selfSignedCert(kp, cn))
    StoredKey(
      kid,
      alg,
      box.encrypt(Jose.encodePrivate(kp.getPrivate), Secrets.signingKey(kid)),
      Jose.publicJwk(kid, alg, kp.getPublic),
      cert.map(Jose.certPem),
      true,
      Instant.now(),
      None
    )
  }

  /**
   * 方式ごとに、使える（今の APP_SECRET で開ける）使用中の鍵がなければ作る（複数ノードが同時に起動しても1つだけ）.
   * 開けない鍵（APP_SECRET を変えて、前の値を APP_SECRET_PREVIOUS に入れていないなど）は無いものとして、新しい鍵を作る.
   * 作った鍵が使用中になり、開けない鍵は使用中でなくなる（消しはしない. APP_SECRET を戻せば、その鍵で出したトークンも確かめられる）.
   */
  def ensure: IO[Unit] =
    store.withKeyLock(store.keysC.flatMap { ks =>
      val live = ks.filter(k => k.active && k.retiredAt.isEmpty)
      Jose.SigningAlgs.filterNot(a => live.exists(k => k.alg == a && decode(k).isDefined)).traverse { a =>
        store.addKeyC(generate(a)).as(a -> live.filter(_.alg == a).map(_.kid))
      }
    }).flatMap(_.traverse_ {
      case (a, unreadable) if unreadable.nonEmpty =>
        // RS256 は SAML の署名の証明書も変わるので、SAML のアプリには新しい証明書（メタデータ）を入れ直してもらう
        val saml = if a == "RS256" then "（SAML の証明書も変わりました）" else ""
        sbirds.observe.Log.report(ErrorCode.SigningKeyReplaced, s"$a: 開けない鍵 ${unreadable.mkString(",")}$saml")
      case _ => IO.unit
    }) *> cache.set(None)

  private def decode(k: StoredKey): Option[SigningKey] =
    for {
      enc <- box.decrypt(k.privateEnc, Secrets.signingKey(k.kid))
      priv <- scala.util.Try(Jose.decodePrivate(k.alg, enc)).toOption
      pub <- Jose.publicKey(k.publicJwk).toOption
    } yield SigningKey(
      k.kid,
      k.alg,
      priv,
      pub,
      k.certPem.flatMap(p => Jose.parseCerts(p).toOption.flatMap(_.headOption))
    )

  def all: IO[List[(StoredKey, SigningKey)]] =
    (cache.get, IO.monotonic).flatMapN {
      (c, now) =>
        c match {
          case Some((at, ks)) if now.toMillis - at < 60000 => IO.pure(ks)
          case _ =>
            store.keys.map(_.filter(_.retiredAt.isEmpty).flatMap(k => decode(k).map(k -> _))).flatTap { ks =>
              IO.whenA(ks.isEmpty)(
                sbirds.observe.Log.println("[sruru] WARNING: 署名鍵を復号できません（APP_SECRET が違う可能性があります）")
              ) *>
                cache.set(Some(now.toMillis -> ks))
            }
        }
    }

  /**
   * その方式の使用中の鍵. 無ければ（開けない鍵だけのときも）作ってから使う. それでも無い方式（一覧に無い方式）だけ、
   * 知らせたうえで RS256 にする. ほかの方式の鍵で黙って署名しない（受け取る側が確かめられなくなる）.
   */
  def active(alg: String): IO[SigningKey] =
    pick(alg).flatMap {
      case Some(k) => IO.pure(k)
      case None => ensure *> pick(alg).flatMap {
          case Some(k) => IO.pure(k)
          case None => pick("RS256").flatMap(_.liftTo[IO](new IllegalStateException("署名鍵を用意できません"))).flatTap(_ =>
              sbirds.observe.Log.report(ErrorCode.SigningAlgFallback, alg)
            )
        }
    }

  private def pick(alg: String): IO[Option[SigningKey]] =
    all.map(_.collectFirst { case (s, k) if s.active && s.alg == alg => k })

  /** SAML の署名に使う鍵（証明書つきの RS256）. */
  def saml: IO[SigningKey] = active("RS256")

  def jwks: IO[Json] = all.map(ks => Json.obj("keys" -> ks.map(_._1.publicJwk).asJson))

  def publicJwks: IO[List[Json]] = all.map(_.map(_._1.publicJwk))

  def rotate(alg: String): IO[StoredKey] = {
    val k = generate(alg)
    store.addKey(k) *> cache.set(None).as(k)
  }

  def retire(kid: String): IO[Boolean] = store.retireKey(kid).flatTap(_ => cache.set(None))
}

object KeyService {
  def create(store: TokenStore, box: SecretBox, cn: String): IO[KeyService] =
    Ref.of[IO, Option[(Long, List[(StoredKey, SigningKey)])]](None).map(new KeyService(store, box, _, cn))
}
