package sruru.api

import sbirds.db.*
import cats.effect.*
import doobie.*
import doobie.implicits.*
import doobie.postgres.implicits.*
import io.circe.Json
import io.circe.syntax.*
import sruru.db.*
import sruru.security.Crypto

import java.nio.charset.StandardCharsets.UTF_8
import java.util.{Base64, UUID}
import javax.crypto.Cipher
import javax.crypto.spec.{GCMParameterSpec, SecretKeySpec}

/** 秘密の値の暗号化（lib の SecretBox の v2）と、前の形式からの書き直し. DB を使う（TEST_DATABASE_URL がなければ飛ばす）. */
class SecretsSpec extends DbSuite {

  private val Secret = "sruru-test-secret-0123456789abcdef"
  private val box = Secrets.box(Secret, Nil)

  /** 前の sruru 独自の SecretBox の形（`v1:` + base64(iv + 暗号文)、鍵は SHA-256("sruru-secret-box:" + secret)、AAD なし）. */
  private def legacy(plain: String): String = {
    val key = new SecretKeySpec(Crypto.sha256("sruru-secret-box:" + Secret), "AES")
    val iv = Crypto.randomBytes(12)
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv))
    "v1:" + Base64.getEncoder.encodeToString(iv ++ c.doFinal(plain.getBytes(UTF_8)))
  }

  private def user(xa: Transactor[IO]): IO[UUID] =
    new UserStore(xa).create(NewUser("sec-" + UUID.randomUUID().toString.take(8), None, "暗号 太郎")).map(_.toOption.get.id)

  private def provider(xa: Transactor[IO], id: UUID, secretEnc: String, syncEnc: Option[String]): IO[Unit] =
    sql"""insert into federation_providers (id, slug, kind, name, issuer, client_id, client_secret_enc, sync_config_enc)
          values ($id, ${"sec-" +
        id.toString.take(8)}, 'oidc', '暗号', 'https://idp.example.com', 'client', $secretEnc, $syncEnc)"""
      .update.run.transact(xa).void

  test("暗号化した列は v2 で、平文が残らない. 別の行の文脈では開けない") {
    assume(dbCfg.isDefined, "TEST_DATABASE_URL がありません")
    val xa = xaFixture()
    val factors = new FactorStore(xa)
    for {
      uid <- user(xa)
      d <- factors.addTotp(uid, "認証アプリ", id => box.encrypt("TOTPSECRET", Secrets.totp(id)))
      raw <- sql"select secret_enc from mfa_totp where id = ${d.id}".query[String].unique.transact(xa)
      keys <- KeyService.create(new TokenStore(xa), box, "sruru")
      k <- keys.rotate("ES256")
      priv <- sql"select private_enc from signing_keys where kid = ${k.kid}".query[String].unique.transact(xa)
    } yield {
      assert(raw.startsWith(box.currentPrefix), raw)
      assert(!raw.contains("TOTPSECRET"))
      assertEquals(box.decrypt(raw, Secrets.totp(d.id)), Some("TOTPSECRET"))
      // 別の行に写した暗号文は開けない
      assertEquals(box.decrypt(raw, Secrets.totp(UUID.randomUUID())), None)
      assert(priv.startsWith(box.currentPrefix), priv)
      assert(box.decrypt(priv, Secrets.signingKey(k.kid)).isDefined)
    }
  }

  test("前の形式（sruru の v1）の値を、起動の書き直しで v2 にする（同じ値として読める）") {
    assume(dbCfg.isDefined, "TEST_DATABASE_URL がありません")
    val xa = xaFixture()
    val factors = new FactorStore(xa)
    val settings = new SettingsStore(xa)
    val pid = UUID.randomUUID()
    val kid = "sec-" + UUID.randomUUID().toString.take(8)
    val sync = Json.obj("adminEmail" -> "admin@example.com".asJson).noSpaces
    for {
      uid <- user(xa)
      d <- factors.addTotp(uid, "認証アプリ", _ => legacy("TOTPSECRET"))
      _ <- sql"""insert into signing_keys (kid, alg, private_enc, public_jwk) values ($kid, 'ES256', ${legacy(
          "PRIVATE"
        )}, '{}'::jsonb)"""
        .update.run.transact(xa)
      _ <- provider(xa, pid, legacy("CLIENTSECRET"), Some(legacy(sync)))
      _ <- settings.put("setup", Json.obj("enc" -> legacy("SETUPTOKEN").asJson))
      // 前の形のまま読める
      _ = assertEquals(box.decrypt(d.secretEnc, Secrets.totp(d.id)), Some("TOTPSECRET"))
      _ <- Secrets.rewrap(xa, new JobLock(xa, "secrets-spec"), box, settings)
      totp <- sql"select secret_enc from mfa_totp where id = ${d.id}".query[String].unique.transact(xa)
      key <- sql"select private_enc from signing_keys where kid = $kid".query[String].unique.transact(xa)
      fed <- new FederationStore(xa).find(pid).map(_.get)
      setup <- settings.get("setup").map(_.flatMap(_.hcursor.get[String]("enc").toOption).get)
      _ <- sql"delete from signing_keys where kid = $kid".update.run.transact(xa)
      _ <- sql"delete from federation_providers where id = $pid".update.run.transact(xa)
      _ <- settings.delete("setup")
    } yield {
      List(totp, key, fed.clientSecretEnc, fed.syncConfigEnc.get, setup).foreach(v =>
        assert(v.startsWith(box.currentPrefix), v)
      )
      assertEquals(box.decrypt(totp, Secrets.totp(d.id)), Some("TOTPSECRET"))
      assertEquals(box.decrypt(key, Secrets.signingKey(kid)), Some("PRIVATE"))
      assertEquals(box.decrypt(fed.clientSecretEnc, Secrets.clientSecret(pid)), Some("CLIENTSECRET"))
      assertEquals(box.decrypt(fed.syncConfigEnc.get, Secrets.syncConfig(pid)), Some(sync))
      assertEquals(box.decrypt(setup, Secrets.setup), Some("SETUPTOKEN"))
    }
  }

  test("前の鍵（APP_SECRET_PREVIOUS）の値を、今の鍵に書き直す") {
    assume(dbCfg.isDefined, "TEST_DATABASE_URL がありません")
    val xa = xaFixture()
    val old = Secrets.box("sruru-old-secret-0123456789abcdefgh", Nil)
    val next = Secrets.box("sruru-new-secret-0123456789abcdefgh", List("sruru-old-secret-0123456789abcdefgh"))
    val pid = UUID.randomUUID()
    for {
      _ <- provider(xa, pid, old.encrypt("CLIENTSECRET", Secrets.clientSecret(pid)), None)
      _ <- rewrapClientSecrets(xa, next)
      enc <- sql"select client_secret_enc from federation_providers where id = $pid".query[String].unique.transact(xa)
      _ <- sql"delete from federation_providers where id = $pid".update.run.transact(xa)
    } yield {
      assert(enc.startsWith(next.currentPrefix), enc)
      assertEquals(
        Secrets.box("sruru-new-secret-0123456789abcdefgh", Nil).decrypt(enc, Secrets.clientSecret(pid)),
        Some("CLIENTSECRET")
      )
    }
  }

  /** 外部の IdP の列だけを書き直す（ほかのテストの行は前の鍵で開けないため、ログを出さないように絞る）. */
  private def rewrapClientSecrets(xa: Transactor[IO], b: sbirds.auth.SecretBox): IO[Unit] =
    sbirds.http.SecretRewrap.column(xa, b, Secrets.columns.find(_.column == "client_secret_enc").get).void

  test("開けない署名鍵は無いものとして作り直し、ほかの方式の鍵で黙って署名しない") {
    assume(dbCfg.isDefined, "TEST_DATABASE_URL がありません")
    val xa = xaFixture()
    val store = new TokenStore(xa)
    // 別の APP_SECRET で作った鍵だけがある状態（ML-DSA-65 だけは今の鍵で開ける）を、テストの間だけ作る
    val other = Secrets.box("sruru-other-secret-0123456789abcdef", Nil)
    for {
      before <- sql"select kid from signing_keys where active".query[String].to[List].transact(xa)
      _ <- sql"update signing_keys set active = false where active".update.run.transact(xa)
      old <- KeyService.create(store, other, "sruru")
      _ <- old.rotate("RS256") *> old.rotate("ES256")
      keys <- KeyService.create(store, box, "sruru")
      _ <- keys.rotate("ML-DSA-65")
      rs <- keys.active("RS256")
      es <- keys.active("ES256")
      ml <- keys.active("ML-DSA-65")
      live <- sql"select kid, alg, private_enc from signing_keys where active".query[(String, String, String)].to[List]
        .transact(xa)
      // 元に戻す（このテストで作った鍵を消し、前の使用中の鍵を戻す）
      _ <- sql"delete from signing_keys where kid <> all(${before.toArray})".update.run.transact(xa)
      _ <- sql"update signing_keys set active = true where kid = any(${before.toArray})".update.run.transact(xa)
    } yield {
      // 求めた方式の鍵で署名する（開ける鍵を作り直した）
      assertEquals((rs.alg, es.alg, ml.alg), ("RS256", "ES256", "ML-DSA-65"))
      // 使用中の鍵は方式ごとに 1 つで、どれも今の鍵で開ける
      assertEquals(live.map(_._2).sorted, List("ES256", "ML-DSA-65", "RS256"))
      assert(live.forall((kid, _, enc) => box.decrypt(enc, Secrets.signingKey(kid)).isDefined))
    }
  }
}
