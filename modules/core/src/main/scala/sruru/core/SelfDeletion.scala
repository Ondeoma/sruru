package sruru.core

import sruru.shared.Branding

/** 利用者が自分のアカウントを削除できるかの判定. */
object SelfDeletion {

  /**
   * 削除できない理由（None なら削除できる）. 管理者は、ほかの管理者がいなくなるおそれがあるので自分では消せない.
   * 外部のディレクトリ（SCIM など）で管理するアカウントは、消しても元のディレクトリから作り直されるので消せない.
   */
  def denial(u: User, isAdmin: Boolean, b: Branding): Option[ErrorCode] =
    if !b.selfDeletion || u.isService then Some(ErrorCode.SelfDeletionDisabled)
    else if u.source != "local" then Some(ErrorCode.SelfDeletionManaged)
    else if isAdmin || u.isAdmin then Some(ErrorCode.SelfDeletionAdmin)
    else None

  /** 確認のために入れたユーザー名が合っているか（前後の空白は無視する）. */
  def confirmed(u: User, typed: String): Boolean = typed.trim == u.username
}
