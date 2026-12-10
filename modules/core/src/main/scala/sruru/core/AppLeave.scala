package sruru.core

/** アプリを解約した利用者を、sruru からも消してよいかの判定. */
object AppLeave {

  /**
   * ユーザーを残す理由（空なら消してよい）.
   *  - admin: 管理者（ほかの管理者に任せる）
   *  - service: サービス用のアカウント
   *  - managed: 外部のディレクトリ（SCIM など）で管理するアカウント（消しても作り直される）
   *  - other_apps: ほかのアプリとつながりがある（利用の記録・同意・トークン）
   *  - groups: 解約したアプリのためではないグループに、手動で入っている（社員など、組織の一員）
   */
  def keepReasons(u: User, isAdmin: Boolean, otherApps: Int, otherGroups: Int): List[String] =
    List(
      Option.when(isAdmin || u.isAdmin)("admin"),
      Option.when(u.isService)("service"),
      Option.when(u.source != "local")("managed"),
      Option.when(otherApps > 0)("other_apps"),
      Option.when(otherGroups > 0)("groups")
    ).flatten
}
