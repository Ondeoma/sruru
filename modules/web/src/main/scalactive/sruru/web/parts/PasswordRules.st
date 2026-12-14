<script lang="scala">
// パスワードの条件の一覧（新しいパスワードの入力欄の下に出す）. 条件がなければ何も出さない
case class Props(rules: List[String])
</script>

<template>
  <ul v-if="props.rules.nonEmpty" class="rules small muted"><li v-for="r in props.rules">{{ r }}</li></ul>
</template>

<style scoped>
.rules { margin: 0 0 .8rem; padding-left: 1.2rem; }
</style>
