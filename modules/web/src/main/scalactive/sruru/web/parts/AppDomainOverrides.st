<script lang="scala">
import io.circe.syntax.*
import sruru.shared.*
import sruru.web.*

import java.util.UUID

// 管理: ドメイン（ホスト名）ごとのアプリケーションの基本設定の上書き（アプリケーションの詳細の画面）.
// そのホスト名でのポータル・ログインと同意の画面・ID トークンのアプリ名と、そのホスト名からの認可の可否に効く.
// 空の項目・「アプリケーションの設定のまま」は上書きしない. グループごとの表示名・ロゴがあれば、そちらが先.
case class Props(appId: String)

case class State(items: RV[List[AppDomainOverrideDto]] = RV(Nil), domains: RV[List[DomainDto]] = RV(Nil),
                 domain: RV[String] = RV(""), name: RV[String] = RV(""), desc: RV[String] = RV(""),
                 logo: RV[Option[String]] = RV(None), enabled: RV[String] = RV(""), portal: RV[String] = RV(""))

def initState() = State()

def url(props: Props): String = s"/api/admin/apps/${props.appId}/domain-overrides"

def mounted(s: State, props: Props): Unit = {
  Toasts.report(Api.domains())(d => s.domains := d.domains.sortBy(_.host))
  Toasts.report(Api.get[List[AppDomainOverrideDto]](url(props)))(s.items := _)
}

def save(s: State, props: Props, items: List[AppDomainOverrideDto]): Unit =
  Toasts.report(Api.put[List[AppDomainOverrideDto]](url(props), AppDomainOverridesReq(items).asJson)) { xs =>
    s.items := xs; Toasts.show("保存しました")
  }

/** 3 択（"" = アプリケーションの設定のまま・"true"・"false"）と Option[Boolean] の行き来 */
def toChoice(b: Option[Boolean]): String = b.fold("")(_.toString)
def fromChoice(v: String): Option[Boolean] = v.toBooleanOption
def label(b: Option[Boolean], yes: String, no: String): String = b.fold("")(v => if (v) yes else no)

def current(items: List[AppDomainOverrideDto], domain: String): Option[AppDomainOverrideDto] =
  items.find(_.domainId.toString == domain)

/** 選んだドメインに上書きがあれば、その値を入力欄に出す（なければ空にする） */
def pick(s: State): Unit = {
  val cur = current(s.items.v, s.domain.v)
  s.name := cur.flatMap(_.name).getOrElse(""); s.desc := cur.flatMap(_.description).getOrElse("")
  s.logo := cur.flatMap(_.logo); s.enabled := toChoice(cur.flatMap(_.enabled)); s.portal := toChoice(cur.flatMap(_.showInPortal))
}

def clear(s: State): Unit = { s.domain := ""; pick(s) }

def add(s: State, props: Props): Unit =
  if (s.domain.v.nonEmpty) {
    val id = UUID.fromString(s.domain.v)
    def text(v: String) = Option(v.trim).filter(_.nonEmpty)
    val x = AppDomainOverrideDto(id, "", text(s.name.v), text(s.desc.v), s.logo.v, fromChoice(s.enabled.v), fromChoice(s.portal.v))
    save(s, props, s.items.v.filterNot(_.domainId == id) :+ x)
    clear(s)
  }

def edit(s: State, x: AppDomainOverrideDto): Unit = { s.domain := x.domainId.toString; pick(s) }

def remove(s: State, props: Props, x: AppDomainOverrideDto): Unit = save(s, props, s.items.v.filterNot(_.domainId == x.domainId))

def rows(s: State) = s.items.mapC(identity)
def hasDomains(s: State) = s.domains.mapC(_.nonEmpty)

/** 選択肢. 上書きのあるドメインには印を付ける */
def candidates(s: State) = computed {
  val set = s.items.v.map(_.domainId).toSet
  s.domains.v.map(d => (d.id.toString, if (set(d.id)) s"${d.host}（上書きあり）" else d.host))
}

def editing(s: State) = computed { current(s.items.v, s.domain.v).isDefined }
def rowClass(s: State, x: AppDomainOverrideDto): String = if (s.domain.v == x.domainId.toString) "selected" else ""
</script>

<template>
  <section v-if="hasDomains(s)" class="panel">
    <h2>ドメインごとの基本設定</h2>
    <p class="small muted">そのホスト名から使うときだけ、アプリケーションの名前・説明・ロゴ・有効・ポータルに出すかを置き換えます
      （ポータル・ログインと同意の画面・sbirds のサービスのヘッダーなど）。「無効」にすると、そのホスト名からはログインできません。
      空の項目はアプリケーションの設定のままです。グループごとの表示名・ロゴがあれば、そちらが使われます。</p>
    <table v-if="rows(s).v.nonEmpty" class="list">
      <thead><tr><th>ドメイン</th><th>表示名・説明</th><th>ロゴ</th><th>有効</th><th>ポータル</th><th></th></tr></thead>
      <tbody>
        <tr v-for="x in rows(s)" :key="x.domainId.toString" :class="rowClass(s, x)">
          <td><span class="badge accent mono">{{ x.host }}</span></td>
          <td><strong v-if="x.name.isDefined">{{ x.name.getOrElse("") }}</strong>
            <div v-if="x.description.isDefined" class="small muted">{{ x.description.getOrElse("") }}</div>
            <span v-if="x.name.isEmpty && x.description.isEmpty" class="muted small">（そのまま）</span></td>
          <td class="logo-cell"><img v-if="x.logo.isDefined" :src="Branding.logoUrl(x.logo)" alt="ロゴ"><span v-if="x.logo.isEmpty" class="muted small">（そのまま）</span></td>
          <td>{{ label(x.enabled, "有効", "無効") }}</td>
          <td>{{ label(x.showInPortal, "出す", "出さない") }}</td>
          <td class="right-cell"><button type="button" class="ghost small" @click="edit(s, x)">編集</button>
            <button type="button" class="ghost small" @click="remove(s, props, x)">外す</button></td>
        </tr>
      </tbody>
    </table>
    <p v-if="rows(s).v.isEmpty" class="small muted">上書きしているドメインはありません。</p>
    <div class="grid2">
      <label class="field"><span>ドメイン</span>
        <select v-model="s.domain" @change="pick(s)"><option value="">（選ぶ）</option><option v-for="d in candidates(s)" :value="d._1">{{ d._2 }}</option></select></label>
      <label class="field"><span>表示名</span><input type="text" v-model="s.name" maxlength="100" placeholder="空ならアプリケーションの名前のまま"></label>
    </div>
    <label class="field"><span>説明</span><input type="text" v-model="s.desc" maxlength="500" placeholder="空ならアプリケーションの説明のまま"></label>
    <div class="grid2">
      <label class="field"><span>有効</span>
        <select v-model="s.enabled"><option value="">アプリケーションの設定のまま</option><option value="true">有効</option><option value="false">無効（このホスト名からは使わせない）</option></select></label>
      <label class="field"><span>ポータルに出す</span>
        <select v-model="s.portal"><option value="">アプリケーションの設定のまま</option><option value="true">出す</option><option value="false">出さない</option></select></label>
    </div>
    <div class="field"><span>ロゴ（任意）</span><LogoPicker :bind="s.logo" emptyLabel="アプリケーションのアイコン" /></div>
    <div class="row add">
      <button type="button" class="small" :disabled="s.domain.mapC(_.isEmpty)" @click="add(s, props)">{{ if (editing(s).v) "更新" else "追加" }}</button>
      <button v-if="s.domain.mapC(_.nonEmpty)" type="button" class="ghost small" @click="clear(s)">やめる</button>
    </div>
  </section>
</template>

<style scoped>
.add { align-items: flex-end; gap: .6rem; }
.right-cell { text-align: right; }
.logo-cell img { max-height: 24px; max-width: 60px; }
tr.selected td { background: var(--accent-weak); }
</style>
