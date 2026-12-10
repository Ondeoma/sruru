<script lang="scala">
import org.scalajs.dom
import sruru.shared.*
import sruru.web.*

import scala.scalajs.js
import scala.scalajs.js.typedarray.ArrayBuffer

// 管理: CSV でのユーザーの一括登録. 読み込んだら、まず確かめ（dryRun）、誤りのない行だけを登録する.
// 文字コードは UTF-8（BOM あり・なし）と Shift_JIS（Excel の「CSV」）を自動で見分ける.
case class Props(onClose: Unit => Unit, onDone: Unit => Unit)

case class State(fileName: RV[String] = RV(""), csv: RV[String] = RV(""), mustChange: RV[Boolean] = RV(true),
                 invite: RV[Boolean] = RV(false), domain: RV[String] = RV(""), result: RV[Option[UserImportDto]] = RV(None),
                 error: RV[String] = RV(""), busy: RV[Boolean] = RV(false))

def initState() = State()

val sample = List(
  "username,name,email,groups,given_name,family_name,password",
  "taro,山田 太郎,taro@example.com,営業;全社員,太郎,山田,",
  "hanako,佐藤 花子,hanako@example.com,全社員,花子,佐藤,"
)

/** UTF-8 として読めなければ Shift_JIS として読む */
def decode(buf: ArrayBuffer): String = {
  val TD = js.Dynamic.global.TextDecoder
  try js.Dynamic.newInstance(TD)("utf-8", js.Dynamic.literal(fatal = true)).decode(buf).asInstanceOf[String]
  catch { case _: Throwable => js.Dynamic.newInstance(TD)("shift_jis").decode(buf).asInstanceOf[String] }
}

def pick(s: State, e: dom.Event): Unit = if (!s.busy.v) Dom.takeFiles(e).headOption.foreach { f =>
  s.fileName := f.name
  s.result := None
  s.error := ""
  Toasts.report(f.asInstanceOf[js.Dynamic].arrayBuffer().asInstanceOf[js.Promise[ArrayBuffer]].toFuture) { b =>
    s.csv := decode(b)
    run(s, dryRun = true)
  }
}

def req(s: State, dryRun: Boolean): UserImportReq =
  UserImportReq(s.csv.v, dryRun, s.mustChange.v, s.invite.v, if (s.invite.v) s.domain.v else "")

def post(s: State, dryRun: Boolean)(f: UserImportDto => Unit): Unit =
  Store.inline(Api.post[UserImportDto]("/api/admin/users/import", Api.json(req(s, dryRun))), s.error, s.busy) { r => s.result := Some(r); f(r) }

def run(s: State, dryRun: Boolean): Unit = post(s, dryRun)(_ => ())

/** 今の設定（案内の有無など）で確かめ直してから、登録する */
def register(s: State, props: Props): Unit = post(s, dryRun = true) { r =>
  val n = okCount(Some(r))
  if (n > 0)
    Dialog.confirm(s"$n 人を登録しますか？" + (if (s.invite.v) "登録した人に、ログインの案内のメールを送ります。" else ""), "登録する") {
      post(s, dryRun = false) { d =>
        Toasts.show(s"${d.rows.count(_.userId.isDefined)} 人を登録しました")
        props.onDone(())
      }
    }
}

/** 誤りのない行の数 */
def okCount(r: Option[UserImportDto]): Int = r.fold(0)(_.rows.count(_.error.isEmpty))
def errCount(r: Option[UserImportDto]): Int = r.fold(0)(_.rows.count(_.error.nonEmpty))
def hasPasswords(r: Option[UserImportDto]): Boolean = r.exists(_.rows.exists(_.password.isDefined))
def resultList(s: State) = s.result.mapC(_.toList)

/** CSV のセル（= + - @ などで始まる値は、表計算ソフトで数式として動かないよう先頭に ' を付ける） */
def cell(v: String): String = "\"" + (if (v.nonEmpty && "=+-@\t\r".contains(v.charAt(0))) "'" + v else v).replace("\"", "\"\"") + "\""

def save(lines: List[String], name: String): Unit =
  Dom.download(new dom.Blob(js.Array[dom.BlobPart]("﻿" + lines.mkString("\r\n")), new dom.BlobPropertyBag { `type` = "text/csv" }), name)

def downloadSample(): Unit = save(sample, "users-sample.csv")

/** 登録の結果（生成したパスワードを含む. 一度だけ） */
def downloadResult(s: State): Unit = s.result.v.foreach { r =>
  save("line,username,name,email,password,error" :: r.rows.map(x =>
    List(x.line.toString, x.username, x.name, x.email.getOrElse(""), x.password.getOrElse(""), x.error).map(cell).mkString(",")), "users-result.csv")
}

def status(x: UserImportRowDto, done: Boolean): (String, String) =
  if (x.error.nonEmpty) (x.error, "error")
  else if (done) ("登録しました", "ok")
  else ("登録できます", "muted")

/** 生成したパスワードを保存できる間は、確かめてから閉じる（背景のクリック・Esc） */
def close(s: State, props: Props): Unit =
  if (s.result.v.exists(_.done) && hasPasswords(s.result.v)) Store.confirmDiscard { props.onClose(()) } else props.onClose(())

def statusClass(x: UserImportRowDto, done: Boolean): String = "small " + status(x, done)._2
</script>

<template>
  <Modal :onClose="_ => close(s, props)" :wide="true">
    <h2>CSV でユーザーを登録</h2>
    <p class="small muted">1 行目は見出しです。<b>username</b>（ユーザー名）は必須で、name（名前）・email・groups（グループの名前. 「;」で区切る）・
      given_name・family_name・phone_number・locale・zoneinfo・password（空なら生成）と、カスタム属性（キーか表示名）を書けます。
      見出しは日本語（ユーザー名・名前・メールアドレス・グループ・パスワードなど）でもかまいません。
      <a href="#" @click.prevent="downloadSample()">見本の CSV</a></p>
    <template v-if="s.result.mapC(r => !r.exists(_.done))">
      <label class="btn">CSV を選ぶ<input type="file" accept=".csv,text/csv" class="hidden" @change="pick(s, event)"></label>
      <span class="small mono">{{ s.fileName }}</span>
      <label class="check"><input type="checkbox" v-model="s.mustChange"><span>次のログインでパスワードを変更させる</span></label>
      <InviteFields :invite="s.invite" :domain="s.domain" />
    </template>
    <p v-if="s.error.v.nonEmpty" class="error small">{{ s.error }}</p>
    <template v-for="r in resultList(s)">
      <p class="small">
        <template v-if="r.done">{{ r.rows.count(_.userId.isDefined) }} 人を登録しました。</template>
        <template v-else>登録できる行: {{ okCount(Some(r)) }} 行</template>
        <span v-if="errCount(Some(r)) > 0" class="error"> / 誤りのある行: {{ errCount(Some(r)) }} 行（登録しません）</span>
      </p>
      <p v-if="r.done && hasPasswords(Some(r))" class="small"><b>生成したパスワードは、いまだけ保存できます。</b>
        <button class="small" @click="downloadResult(s)">結果を CSV で保存</button></p>
      <div class="table-wrap rows">
        <table class="list">
          <thead><tr><th>行</th><th>ユーザー名</th><th>名前</th><th class="hide-sp">メールアドレス</th><th class="hide-sp">グループ</th><th>結果</th></tr></thead>
          <tbody>
            <tr v-for="x in r.rows" :key="x.line.toString">
              <td class="small">{{ x.line }}</td>
              <td class="mono small">{{ x.username }}</td>
              <td>{{ x.name }}</td>
              <td class="small hide-sp">{{ x.email.getOrElse("") }}</td>
              <td class="small hide-sp">{{ x.groups.mkString(", ") }}</td>
              <td :class="statusClass(x, r.done)">{{ status(x, r.done)._1 }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
    <div class="actions">
      <button type="button" @click="props.onClose(())">閉じる</button>
      <button v-if="s.result.mapC(r => r.exists(x => !x.done && okCount(Some(x)) > 0))" class="primary" :disabled="s.busy" @click="register(s, props)">{{ okCount(s.result.v) }} 人を登録する</button>
    </div>
  </Modal>
</template>

<style scoped>
.rows { max-height: 50vh; overflow-y: auto; margin-top: .6rem; }
.ok { color: var(--ok, #2a7); }
.check, .invite { margin-top: .6rem; }
</style>
