<script lang="scala">
import sruru.shared.*
import sruru.web.*


// 管理: ログインの案内（ログインの URL・ユーザー名・最初のパスワード）をメールで送るかと、URL のホスト名.
// ホスト名の初期値は、いま開いている画面のホスト名（登録したドメインのとき）. domain は空なら既定のホスト名.
case class Props(invite: RV[Boolean], domain: RV[String])

case class State(primary: RV[String] = RV(""), domains: RV[List[DomainDto]] = RV(Nil))

def initState() = State()

def mounted(s: State, props: Props): Unit =
  Toasts.report(Api.domains()) { d =>
    s.primary := d.primaryUrl.replaceFirst("^https?://", "")
    s.domains := d.domains.sortBy(_.host)
    if (props.domain.v.isEmpty) props.domain := d.domains.find(x => d.current.contains(x.id)).fold("")(_.host)
  }
</script>

<template>
  <div class="invite">
    <label class="check"><input type="checkbox" v-model="props.invite"><span>ログインの案内をメールで送る<span class="hint">ログインの URL・ユーザー名・最初のパスワードを本人のメールアドレスに送ります（パスワードは画面に出しません）</span></span></label>
    <label v-if="props.invite.v && s.domains.v.nonEmpty" class="field"><span>ログインの URL</span>
      <select v-model="props.domain">
        <option value="">{{ s.primary }}（既定）</option>
        <option v-for="d in s.domains" :value="d.host">{{ d.host }}</option>
      </select></label>
  </div>
</template>
