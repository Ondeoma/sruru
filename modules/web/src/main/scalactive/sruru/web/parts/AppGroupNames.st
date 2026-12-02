<script lang="scala">
import io.circe.syntax.*
import sruru.shared.*
import sruru.web.*

import java.util.UUID
import scala.scalajs.concurrent.JSExecutionContext.Implicits.queue

// 管理: グループごとのアプリケーションの表示名・ロゴの上書き（アプリケーションの詳細の画面）.
// 所属するグループのうち優先度の大きいものの名前・ロゴが、ポータルと sbirds のサービス（ID トークンの sbirds_apps・sbirds_logos）に出る.
// 名前だけ・ロゴだけの上書きもできる.
case class Props(appId: String)

case class State(items: RV[List[AppGroupNameDto]] = RV(Nil), groups: RV[List[GroupDto]] = RV(Nil),
                 group: RV[String] = RV(""), name: RV[String] = RV(""), logo: RV[Option[String]] = RV(None))

def initState() = State()

def url(props: Props): String = s"/api/admin/apps/${props.appId}/group-names"

def mounted(s: State, props: Props): Unit = {
  Api.groups().foreach(gs => s.groups := gs.sortBy(_.name))
  Toasts.report(Api.get[List[AppGroupNameDto]](url(props)))(s.items := _)
}

def save(s: State, props: Props, items: List[AppGroupNameDto]): Unit =
  Toasts.report(Api.put[List[AppGroupNameDto]](url(props), AppGroupNamesReq(items).asJson)) { xs => s.items := xs; Toasts.show("保存しました") }

/** 選んだグループに上書きがあれば、その名前・ロゴを入力欄に出す（なければ空にする） */
def pick(s: State): Unit = {
  val cur = current(s.items.v, s.group.v)
  s.name := cur.fold("")(_.name); s.logo := cur.flatMap(_.logo)
}

def current(items: List[AppGroupNameDto], group: String): Option[AppGroupNameDto] =
  items.find(_.groupId.toString == group)

def add(s: State, props: Props): Unit =
  if (s.group.v.nonEmpty && (s.name.v.trim.nonEmpty || s.logo.v.isDefined)) {
    val gid = UUID.fromString(s.group.v)
    save(s, props, s.items.v.filterNot(_.groupId == gid) :+ AppGroupNameDto(gid, "", s.name.v.trim, s.logo.v))
    s.group := ""; s.name := ""; s.logo := None
  }

def edit(s: State, x: AppGroupNameDto): Unit = { s.group := x.groupId.toString; pick(s) }

def remove(s: State, props: Props, x: AppGroupNameDto): Unit = save(s, props, s.items.v.filterNot(_.groupId == x.groupId))

def rows(s: State) = s.items.mapC(identity)

/** 選択肢. 上書きのあるグループには印を付ける */
def candidates(s: State) = computed {
  val set = s.items.v.map(_.groupId).toSet
  s.groups.v.map(g => (g.id.toString, if (set(g.id)) s"${g.name}（上書きあり）" else g.name))
}

def editing(s: State) = computed { current(s.items.v, s.group.v).isDefined }
def rowClass(s: State, x: AppGroupNameDto): String = if (s.group.v == x.groupId.toString) "selected" else ""
</script>

<template>
  <section class="panel">
    <h2>グループごとの表示名・ロゴ</h2>
    <p class="small muted">そのグループのメンバーには、アプリケーションの名前・アイコンの代わりにこの名前・ロゴが出ます（ポータルと、sbirds のサービスのヘッダーなど）。
      複数のグループに上書きがあるときは、グループの優先度の大きい方が使われます。名前だけ・ロゴだけの上書きもできます。</p>
    <table v-if="rows(s).v.nonEmpty" class="list">
      <thead><tr><th>上書きしているグループ</th><th>表示名</th><th>ロゴ</th><th></th></tr></thead>
      <tbody>
        <tr v-for="x in rows(s)" :key="x.groupId.toString" :class="rowClass(s, x)">
          <td><span class="badge accent">{{ x.groupName }}</span></td>
          <td><strong v-if="x.name.nonEmpty">{{ x.name }}</strong><span v-if="x.name.isEmpty" class="muted small">（アプリケーションの名前のまま）</span></td>
          <td class="logo-cell"><img v-if="x.logo.isDefined" :src="Branding.logoUrl(x.logo)" alt="ロゴ"><span v-if="x.logo.isEmpty" class="muted small">（アイコンのまま）</span></td>
          <td class="right-cell"><button type="button" class="ghost small" @click="edit(s, x)">編集</button>
            <button type="button" class="ghost small" @click="remove(s, props, x)">外す</button></td>
        </tr>
      </tbody>
    </table>
    <p v-if="rows(s).v.isEmpty" class="small muted">上書きしているグループはありません。</p>
    <div class="row add">
      <label class="field"><span>グループ</span>
        <select v-model="s.group" @change="pick(s)"><option value="">（選ぶ）</option><option v-for="g in candidates(s)" :value="g._1">{{ g._2 }}</option></select></label>
      <label class="field grow"><span>表示名</span><input type="text" v-model="s.name" maxlength="100" placeholder="空ならアプリケーションの名前のまま"></label>
      <button type="button" class="small" @click="add(s, props)">{{ if (editing(s).v) "更新" else "追加" }}</button>
    </div>
    <div class="field"><span>ロゴ（任意）</span><LogoPicker :bind="s.logo" emptyLabel="アプリケーションのアイコン" /></div>
  </section>
</template>

<style scoped>
.add { align-items: flex-end; gap: .6rem; }
.right-cell { text-align: right; }
.logo-cell img { max-height: 24px; max-width: 60px; }
tr.selected td { background: var(--accent-weak); }
</style>
