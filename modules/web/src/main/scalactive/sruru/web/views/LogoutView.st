<script lang="scala">
import org.scalajs.dom
import sruru.shared.*
import sruru.web.*
import sruru.web.parts.*

import scala.scalajs.concurrent.JSExecutionContext.Implicits.queue

// ログアウトの確認（アプリの画面から来たと確かめられないとき. /oauth2/logout が移してくる）.
// 「ログアウトする」は /oauth2/logout へ POST する（同じサイトからの POST なので SameSite=Lax の Cookie が付き、確認なしで進む）
case class State(app: RV[Option[AppBriefDto]] = RV(None),
                 account: RV[Option[AccountDto]] = RV(None),
                 busy: RV[Boolean] = RV(false))

def initState() = State()

/** /oauth2/logout に渡し直すパラメータ（サーバーが確かめたものだけが来る） */
val Keys: List[String] = List("client_id", "post_logout_redirect_uri", "state", "ui_locales")

def mounted(s: State): Unit = {
  pageTitle("ログアウト")
  Api.param("client_id").foreach(c => Api.get[AppBriefDto](s"/api/logout-app?client_id=${Api.enc(c)}").foreach(a => s.app := Some(a)))
  Api.accounts().foreach(as => s.account := as.find(_.active))
}

def logout(s: State): Unit = {
  s.busy := true
  val f = dom.document.createElement("form").asInstanceOf[dom.HTMLFormElement]
  f.method = "post"
  f.action = "/oauth2/logout"
  Keys.flatMap(k => Api.param(k).map(k -> _)).foreach { (k, v) =>
    val i = dom.document.createElement("input").asInstanceOf[dom.HTMLInputElement]
    i.`type` = "hidden"
    i.name = k
    i.value = v
    f.appendChild(i)
  }
  dom.document.body.appendChild(f)
  f.submit()
}

/** キャンセル: sruru にはログインしたまま、アプリ（なければポータル）へ戻る */
def cancel(): Unit = Nav.goto(Api.param("post_logout_redirect_uri").getOrElse("/"))

def apps(s: State) = s.app.mapC(_.toList)
def accounts(s: State) = s.account.mapC(_.toList)
</script>

<template>
  <PublicCard>
    <div class="head">
      <template v-for="a in apps(s)">
        <AppIcon :name="a.name" :iconUrl="a.iconUrl" :size="52" />
        <div class="small muted">「{{ a.name }}」からログアウトしました</div>
      </template>
      <h1>{{ Store.title }} からもログアウトしますか？</h1>
    </div>
    <template v-for="a in accounts(s)">
      <div class="acct">
        <Avatar :user="Some(Users.person(a))" :size="34" />
        <span class="grow left"><span class="nm">{{ a.name }}</span><br><span class="muted small">{{ a.username }}</span></span>
      </div>
    </template>
    <p class="small muted">ログアウトすると、ほかのアプリを開くときにもう一度ログインが要ります。共用のパソコンでは、ログアウトしてください。</p>
    <div class="row btns">
      <button class="grow" :disabled="s.busy" @click="cancel()">ログインしたまま戻る</button>
      <button class="primary grow" :disabled="s.busy" @click="logout(s)">ログアウトする</button>
    </div>
  </PublicCard>
</template>

<style scoped>
.head { display: flex; flex-direction: column; align-items: center; gap: .4rem; margin-bottom: .8rem; text-align: center; }
.head h1 { margin: .3rem 0 0; }
.acct { display: flex; align-items: center; gap: .7rem; padding: .55rem .8rem; border: 1px solid var(--line); border-radius: 8px; margin-bottom: .8rem; }
.left { text-align: left; }
.nm { font-weight: 600; }
.btns { margin-top: 1rem; }
</style>
