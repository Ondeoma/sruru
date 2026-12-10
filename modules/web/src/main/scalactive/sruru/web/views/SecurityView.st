<script lang="scala">
import io.circe.syntax.*
import sruru.shared.*
import sruru.web.*
import sruru.web.parts.*

import scala.scalajs.concurrent.JSExecutionContext.Implicits.queue

// 個人設定: セキュリティ（パスワード・2段階認証・パスキー・証明書・通知（プッシュ）・ログインしている端末・許可したアプリ・画面の色）
case class State(current: RV[String] = RV(""), next: RV[String] = RV(""), next2: RV[String] = RV(""), pwError: RV[String] = RV(""),
                 pwBusy: RV[Boolean] = RV(false),
                 totp: RV[Option[TotpSetupDto]] = RV(None), totpName: RV[String] = RV("認証アプリ"), totpCode: RV[String] = RV(""),
                 totpError: RV[String] = RV(""), codes: RV[List[String]] = RV(Nil),
                 certs: RV[List[UserCertDto]] = RV(Nil), pem: RV[String] = RV(""), addingCert: RV[Boolean] = RV(false),
                 sessions: RV[List[LoginSessionDto]] = RV(Nil), consents: RV[List[ConsentDto]] = RV(Nil),
                 passkeys: RV[List[PasskeyDto]] = RV(Nil), pkName: RV[String] = RV(""), pkError: RV[String] = RV(""),
                 pkBusy: RV[Boolean] = RV(false), trusted: RV[List[TrustedBrowserDto]] = RV(Nil))

def initState() = State()

def mounted(s: State): Unit = {
  pageTitle("セキュリティ")
  loadCerts(s)
  loadSessions(s)
  loadPasskeys(s)
  loadTrusted(s)
  Api.get[List[ConsentDto]]("/api/me/consents").foreach(s.consents := _)
}

// ---------------------------------------------------------------- アカウントの削除

def deleteAccount(m: MeDto): Unit =
  Dialogs.typeToConfirm(s"アカウント「${m.username}」を削除します。ログインできなくなり、元に戻せません。", m.username, "削除する") {
    Toasts.report(Api.postUnit("/api/me/delete", DeleteMeReq(m.username).asJson)) { _ =>
      if (Store.accounts.v.exists(a => a.userId != m.id)) Nav.goto("/") else Nav.goto("/logged-out")
    }
  }

def loadCerts(s: State): Unit = Api.get[List[UserCertDto]]("/api/me/certs").foreach(s.certs := _)
def loadSessions(s: State): Unit = Api.get[List[LoginSessionDto]]("/api/me/sessions").foreach(s.sessions := _)

// ---------------------------------------------------------------- 2段階認証を省略しているブラウザ

def loadTrusted(s: State): Unit = Api.get[List[TrustedBrowserDto]]("/api/me/trusted-browsers").foreach(s.trusted := _)

def forgetTrusted(s: State, b: Option[TrustedBrowserDto]): Unit =
  Dialog.confirm(b.fold("2 段階認証を省略しているブラウザをすべて取り消しますか？")(_ => "このブラウザでの省略を取り消しますか？"), "取り消す") {
    Toasts.report(Api.delete("/api/me/trusted-browsers" + b.fold("")(x => s"/${x.id}"))) { _ =>
      Toasts.show("取り消しました。次のログインから 2 段階認証を求めます")
      loadTrusted(s)
    }
  }

// ---------------------------------------------------------------- パスキー

def loadPasskeys(s: State): Unit = Api.get[List[PasskeyDto]]("/api/me/passkeys").foreach(s.passkeys := _)

/** このホスト名にパスキーを登録する（要求をもらい、ブラウザに作らせ、結果を送る）. */
def addPasskey(s: State): Unit = if (!s.pkBusy.v) {
  val f = for {
    o <- Api.post[PasskeyOptionsDto]("/api/me/passkeys/options")
    cred <- WebAuthnJs.create(o.publicKey)
    k <- Api.post[PasskeyDto]("/api/me/passkeys", PasskeyRegisterReq(o.challengeId.get, s.pkName.v.trim, cred).asJson)
  } yield k
  Store.inline(f, s.pkError, s.pkBusy) { k =>
    s.pkName := ""
    Toasts.show(s"パスキー「${k.name}」を登録しました")
    loadPasskeys(s)
    Store.reloadMe()
  }
}

def removePasskey(s: State, k: PasskeyDto): Unit = Dialog.confirm(s"パスキー「${k.name}」を外しますか？", "外す") {
  Toasts.report(Api.delete(s"/api/me/passkeys/${k.id}")) { _ => Toasts.show("外しました"); loadPasskeys(s); Store.reloadMe() }
}

def host: String = org.scalajs.dom.window.location.hostname
def passkeySupported: Boolean = WebAuthnJs.supported

// ---------------------------------------------------------------- パスワード

def changePassword(s: State): Unit =
  if (s.next.v != s.next2.v) s.pwError := "確認のパスワードが一致しません"
  else Store.inline(Api.postUnit("/api/me/password", PasswordChangeReq(s.current.v, s.next.v).asJson), s.pwError, s.pwBusy) { _ =>
    s.current := ""; s.next := ""; s.next2 := ""
    Toasts.show("パスワードを変更しました")
    Store.reloadMe()
  }

// ---------------------------------------------------------------- 2段階認証

def startTotp(s: State): Unit = Toasts.report(Api.post[TotpSetupDto]("/api/me/totp")) { t => s.totp := Some(t); s.totpCode := ""; s.totpError := "" }

def verifyTotp(s: State): Unit = s.totp.v.foreach { t =>
  Store.inline(Api.post[RecoveryCodesDto]("/api/me/totp/verify", TotpVerifyReq(t.id, s.totpCode.v.replace(" ", "").trim, s.totpName.v.trim).asJson),
    s.totpError) { r =>
    s.totp := None
    s.codes := r.codes
    Toasts.show("認証アプリを登録しました")
    Store.reloadMe()
  }
}

def removeTotp(t: TotpDto): Unit = Dialog.confirm(s"認証アプリ「${t.name}」を外しますか？", "外す") {
  Toasts.report(Api.delete(s"/api/me/totp/${t.id}")) { _ => Toasts.show("外しました"); Store.reloadMe() }
}

/** メールで届くコードでの2段階認証を有効・無効にする */
def setEmailMfa(on: Boolean): Unit =
  if (on) Toasts.report(Api.putUnit("/api/me/mfa/email", MfaEmailReq(true).asJson)) { _ => Toasts.show("有効にしました"); Store.reloadMe() }
  else Dialog.confirm("メールのコードでの2段階認証を無効にしますか？", "無効にする") {
    Toasts.report(Api.putUnit("/api/me/mfa/email", MfaEmailReq(false).asJson)) { _ => Toasts.show("無効にしました"); Store.reloadMe() }
  }

def regenerate(s: State): Unit =
  Dialog.confirm("回復コードを作り直しますか？今までのコードは使えなくなります。", "作り直す") {
    Toasts.report(Api.post[RecoveryCodesDto]("/api/me/recovery-codes")) { r => s.codes := r.codes; Store.reloadMe() }
  }

// ---------------------------------------------------------------- 証明書

def addCert(s: State): Unit = Toasts.report(Api.post[UserCertDto]("/api/me/certs", CertReq(s.pem.v.trim).asJson)) { _ =>
  s.pem := ""; s.addingCert := false; Toasts.show("証明書を登録しました"); loadCerts(s)
}

def removeCert(s: State, c: UserCertDto): Unit = Dialog.confirm(s"証明書「${c.subject}」を外しますか？", "外す") {
  Toasts.report(Api.delete(s"/api/me/certs/${c.id}"))(_ => loadCerts(s))
}

def loadPemFile(s: State, e: org.scalajs.dom.Event): Unit = Dom.takeFiles(e).headOption.foreach { f =>
  f.asInstanceOf[scala.scalajs.js.Dynamic].text().asInstanceOf[scala.scalajs.js.Promise[String]].toFuture.foreach(s.pem := _)
}

// ---------------------------------------------------------------- 端末・許可

def endSession(s: State, x: LoginSessionDto): Unit = Toasts.report(Api.delete(s"/api/me/sessions/${x.id}"))(_ => loadSessions(s))

def endOthers(s: State): Unit = Dialog.confirm("この端末以外のログインをすべて終わらせますか？", "終わらせる") {
  Toasts.report(Api.delete("/api/me/sessions"))(_ => loadSessions(s))
}

def revoke(s: State, c: ConsentDto): Unit =
  Dialog.confirm(s"「${c.app.name}」への許可を取り消しますか？このアプリでは、もう一度ログインと許可が必要になります。", "取り消す") {
    Toasts.report(Api.delete(s"/api/me/consents/${c.app.id}")) { _ => s.consents := s.consents.v.filterNot(_.app.id == c.app.id) }
  }

def me = Store.me.mapC(_.toList)
def canPassword = Store.me.mapC(_.exists(m => m.passwordSet || m.source == "local"))
def rules = Store.me.mapC(_.map(_.passwordRules).getOrElse(Nil))
def setup(s: State) = s.totp.mapC(_.toList)
def showCerts(s: State) = computed { Store.config.v.exists(_.certEnabled) || s.certs.v.nonEmpty }
def others(s: State) = s.sessions.mapC(_.exists(!_.current))
</script>

<template>
  <div class="page narrow">
    <h1>個人設定</h1>
    <MeTabs />
    <template v-for="m in me">
      <form v-if="canPassword" class="panel" @submit.prevent="changePassword(s)">
        <h2>パスワード</h2>
        <div class="grid3">
          <label v-if="m.passwordSet" class="field"><span>今のパスワード</span><input type="password" v-model="s.current" autocomplete="current-password"></label>
          <label class="field"><span>新しいパスワード</span><input type="password" v-model="s.next" autocomplete="new-password"></label>
          <label class="field"><span>新しいパスワード（確認）</span><input type="password" v-model="s.next2" autocomplete="new-password"></label>
        </div>
        <ul v-if="rules.mapC(_.nonEmpty)" class="rules small muted"><li v-for="r in rules">{{ r }}</li></ul>
        <p v-if="s.pwError.v.nonEmpty" class="error small">{{ s.pwError }}</p>
        <button type="submit" class="primary" :disabled="s.pwBusy">{{ if (m.passwordSet) "変更する" else "設定する" }}</button>
      </form>

      <section class="panel">
        <h2>2段階認証</h2>
        <p class="small muted">ログインのときに、パスワードに加えて認証アプリかメールで届くコードを入力します。
          <span v-if="m.mfa.required" class="badge warn">このアカウントでは必須です</span></p>
        <div v-if="m.mfa.totp.nonEmpty" class="table-wrap">
          <table class="list">
            <thead><tr><th>認証アプリ</th><th>登録した日</th><th></th></tr></thead>
            <tbody>
              <tr v-for="t in m.mfa.totp" :key="t.id">
                <td>{{ t.name }}</td><td class="small">{{ Fmt.date(t.createdAt) }}</td>
                <td class="nowrap right-cell"><button class="ghost small" @click="removeTotp(t)">外す</button></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="small">認証アプリはまだ登録していません。</p>
        <template v-if="setup(s).mapC(_.isEmpty)">
          <p><button @click="startTotp(s)">＋ 認証アプリを登録する</button></p>
        </template>
        <div v-for="t in setup(s)" class="enroll">
          <p class="small">スマートフォンの認証アプリ（Google Authenticator・Microsoft Authenticator など）でこの QR コードを読み取り、表示された 6 桁のコードを入力してください。</p>
          <QrCode :uri="t.uri" :secret="t.secret" />
          <form @submit.prevent="verifyTotp(s)">
            <div class="grid2">
              <label class="field"><span>名前（どの端末か分かるように）</span><input type="text" v-model="s.totpName"></label>
              <label class="field"><span>認証アプリのコード</span><input type="text" v-model="s.totpCode" inputmode="numeric" autocomplete="one-time-code" class="otp"></label>
            </div>
            <p v-if="s.totpError.v.nonEmpty" class="error small">{{ s.totpError }}</p>
            <div class="row"><button type="submit" class="primary">登録する</button><button type="button" @click="s.totp := None">やめる</button></div>
          </form>
        </div>
        <template v-if="m.mfa.totp.nonEmpty">
          <h3>回復コード</h3>
          <p class="small">残り {{ m.mfa.recoveryRemaining }} 個。認証アプリを使えなくなったときに使います。</p>
          <p><button class="small" @click="regenerate(s)">回復コードを作り直す</button></p>
        </template>
        <div v-if="s.codes.mapC(_.nonEmpty)" class="secret">
          <RecoveryCodes :codes="s.codes.v" />
          <button class="small" @click="s.codes := Nil">閉じる</button>
        </div>
        <template v-if="m.mfa.emailAvailable">
          <h3>メールで届くコード</h3>
          <p class="small">ログインのときに、登録したメールアドレスに届く確認コードを入力します（認証アプリがなくても使えます）。
            <span v-if="m.mfa.emailEnabled" class="badge ok">有効</span></p>
          <p v-if="!m.emailVerified" class="small muted">使うには、プロフィールでメールアドレスの確認を済ませてください。</p>
          <p v-if="m.emailVerified && !m.mfa.emailEnabled"><button @click="setEmailMfa(true)">メールのコードを有効にする</button></p>
          <p v-if="m.mfa.emailEnabled"><button class="small" @click="setEmailMfa(false)">無効にする</button></p>
          <p v-if="m.mfa.totp.nonEmpty && !m.mfa.emailEnabled" class="small muted">認証アプリが手元にないときも、メールで届くコードでログインできます。</p>
        </template>
        <template v-if="s.trusted.mapC(_.nonEmpty)">
          <div class="row trusted-head"><h3 class="grow">2 段階認証を省略しているブラウザ</h3>
            <button class="small" @click="forgetTrusted(s, None)">すべて取り消す</button></div>
          <div class="table-wrap">
            <table class="list">
              <thead><tr><th>ブラウザ</th><th>選んだ日</th><th>期限</th><th></th></tr></thead>
              <tbody>
                <tr v-for="b in s.trusted" :key="b.id.toString">
                  <td>{{ Fmt.browser(b.userAgent) }} <span v-if="b.current" class="badge accent">このブラウザ</span></td>
                  <td class="small">{{ Fmt.date(b.createdAt) }}</td>
                  <td class="small">{{ Fmt.date(b.expiresAt) }}</td>
                  <td class="nowrap right-cell"><button class="ghost small" @click="forgetTrusted(s, Some(b))">取り消す</button></td>
                </tr>
              </tbody>
            </table>
          </div>
        </template>
      </section>

      <section v-if="m.mfa.passkeyAvailable" class="panel">
        <h2>パスキー</h2>
        <p class="small muted">指紋・顔・PIN など、端末のロックの解除と同じ操作でログインできます（パスワードは要りません）。
          パスワードでログインするときの 2 段階認証にも使えます。パスキーはホスト名ごとに登録します（このホスト名は <span class="mono">{{ host }}</span>）。</p>
        <div v-if="s.passkeys.mapC(_.nonEmpty)" class="table-wrap">
          <table class="list">
            <thead><tr><th>名前</th><th>ホスト名</th><th>登録した日</th><th>最後に使った日</th><th></th></tr></thead>
            <tbody>
              <tr v-for="k in s.passkeys" :key="k.id.toString">
                <td>{{ k.name }} <span v-if="k.synced" class="badge">同期</span></td>
                <td class="small mono">{{ k.rpId }} <span v-if="k.current" class="badge ok">このホスト名</span></td>
                <td class="small">{{ Fmt.date(k.createdAt) }}</td>
                <td class="small">{{ k.lastUsedAt.fold("—")(Fmt.date) }}</td>
                <td class="nowrap right-cell"><button class="ghost small" @click="removePasskey(s, k)">外す</button></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="small">パスキーはまだ登録していません。</p>
        <template v-if="passkeySupported">
          <form class="row add-pk" @submit.prevent="addPasskey(s)">
            <label class="field grow"><span>名前（どの端末か分かるように）</span><input type="text" v-model="s.pkName" maxlength="100" placeholder="例: 仕事用の MacBook"></label>
            <button type="submit" :disabled="s.pkBusy">＋ このホスト名にパスキーを登録する</button>
          </form>
          <p v-if="s.pkError.v.nonEmpty" class="error small">{{ s.pkError }}</p>
        </template>
        <p v-else class="small muted">このブラウザではパスキーを使えません。</p>
      </section>

      <section v-if="showCerts(s)" class="panel">
        <div class="row"><h2 class="grow">クライアント証明書</h2><button class="small" @click="s.addingCert := !s.addingCert.v">＋ 登録</button></div>
        <p class="small muted">登録した証明書を使って、パスワードなしでログインできます。</p>
        <div v-if="s.addingCert" class="add-cert">
          <label class="field"><span>証明書（PEM 形式。-----BEGIN CERTIFICATE----- から）</span><textarea class="code" v-model="s.pem"></textarea></label>
          <div class="row">
            <label class="btn small">ファイルから読む<input type="file" accept=".pem,.crt,.cer" class="hidden" @change="loadPemFile(s, event)"></label>
            <span class="grow"></span>
            <button class="primary small" @click="addCert(s)">登録する</button>
          </div>
        </div>
        <div v-if="s.certs.mapC(_.nonEmpty)" class="table-wrap">
          <table class="list">
            <thead><tr><th>サブジェクト</th><th>発行者</th><th>有効期限</th><th></th></tr></thead>
            <tbody>
              <tr v-for="c in s.certs" :key="c.id">
                <td class="small break">{{ c.subject }}</td><td class="small break">{{ c.issuer }}</td><td class="small nowrap">{{ Fmt.date(c.notAfter) }}</td>
                <td><button class="ghost small" @click="removeCert(s, c)">外す</button></td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <h2>通知</h2>
        <p class="small muted">パスワードの変更・2段階認証の解除・アカウントのロックなど、アカウントの安全にかかわる出来事を、この端末に通知します。</p>
        <p><PushToggle /></p>
      </section>

      <section class="panel">
        <div class="row"><h2 class="grow">ログインしている端末</h2><button v-if="others(s)" class="small" @click="endOthers(s)">ほかの端末をすべてログアウト</button></div>
        <div class="table-wrap">
          <table class="list">
            <thead><tr><th>ブラウザ</th><th>IP アドレス</th><th>ログイン</th><th>最後の操作</th><th></th></tr></thead>
            <tbody>
              <tr v-for="x in s.sessions" :key="x.id">
                <td>{{ Fmt.browser(x.userAgent) }} <span v-if="x.current" class="badge accent">この端末</span><div class="muted small">{{ Fmt.amr(x.amr) }}</div></td>
                <td class="small mono">{{ x.ip.getOrElse("") }}</td>
                <td class="small nowrap">{{ Fmt.dateTime(x.createdAt) }}</td>
                <td class="small nowrap">{{ Fmt.ago(x.lastSeenAt) }}</td>
                <td><button v-if="!x.current" class="ghost small" @click="endSession(s, x)">ログアウト</button></td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <h2>許可したアプリケーション</h2>
        <div v-if="s.consents.mapC(_.nonEmpty)" class="table-wrap">
          <table class="list">
            <thead><tr><th>アプリケーション</th><th>許可した情報</th><th>日時</th><th></th></tr></thead>
            <tbody>
              <tr v-for="c in s.consents" :key="c.app.id">
                <td><div class="row"><AppIcon :name="c.app.name" :iconUrl="c.app.iconUrl" :size="24" />{{ c.app.name }}</div></td>
                <td class="small">{{ c.scopes.mkString(", ") }}</td>
                <td class="small nowrap">{{ Fmt.date(c.createdAt) }}</td>
                <td><button class="ghost small" @click="revoke(s, c)">取り消す</button></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="small muted">許可したアプリケーションはありません。</p>
      </section>

      <section class="panel">
        <h2>画面の色</h2>
        <p class="small muted">この端末に記憶します。</p>
        <div class="chips">
          <button v-for="o in Theme.options" :class='if (Theme.current.v == o._1) "chip active" else "chip"' @click="Theme.set(o._1)">{{ o._2 }}</button>
        </div>
      </section>

      <section v-if="m.canDeleteSelf" class="panel">
        <h2>アカウントの削除</h2>
        <p class="small muted">アカウントを削除すると、このアカウントでどのサービスにもログインできなくなります。元に戻せません。</p>
        <p><button class="danger" @click="deleteAccount(m)">アカウントを削除する</button></p>
      </section>
    </template>
  </div>
</template>

<style scoped>
.rules { margin: 0 0 .8rem; padding-left: 1.2rem; }
.enroll { border: 1px solid var(--line); border-radius: 10px; padding: .8rem 1rem; margin: .8rem 0; }
.add-cert { margin-bottom: .8rem; }
.add-pk { align-items: flex-end; gap: .6rem; margin-top: .6rem; }
.add-pk .field { margin-bottom: 0; }
.trusted-head { margin-top: 1rem; }
.trusted-head h3 { margin: 0; }
.add-pk button { padding-top: .45rem; padding-bottom: .45rem; }
.right-cell { text-align: right; }
</style>
