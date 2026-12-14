package sruru.api

import cats.effect.*
import cats.syntax.all.*
import org.http4s.*
import sruru.core.*
import sruru.db.*
import sbirds.auth.SecretBox

import java.util.UUID

/**
 * 管理 API（システム管理者のみ）. 管理の対象ごとの Routes をまとめる（パスの一覧はそれぞれの先頭）.
 *  - 利用者: AdminUserRoutes（/api/admin/users…）
 *  - グループ: AdminGroupRoutes（/api/admin/groups…・/api/admin/expr/test）
 *  - アプリケーション: AdminAppRoutes（/api/admin/apps…（知らせの状態・再開を含む）・/api/admin/saml/parse-metadata）
 *  - 外部の IdP・認証局: AdminFederationRoutes（/api/admin/federation…・/api/admin/cert-authorities…）
 *  - 全体の設定: AdminSettingsRoutes（dashboard・idp-info・attributes・policies・logos・tokens・keys）
 *  - 監査ログ: AdminAuditRoutes（/api/admin/audit…）
 */
final class AdminRoutes(dir: Directory,
                        factors: FactorStore,
                        sessions: SessionStore,
                        tokens: TokenStore,
                        apps: AppStore,
                        fedStore: FederationStore,
                        fed: FederationService,
                        auditStore: AuditStore,
                        keys: KeyService,
                        me: MeRoutes,
                        login: LoginService,
                        claims: Claims,
                        policies: PolicyService,
                        audit: AuditService,
                        box: SecretBox,
                        settings: SettingsStore,
                        icons: SiteIcon,
                        domains: Domains,
                        updates: UserUpdateStore,
                        auth: SessionAuth,
                        cfg: ApiConfig) {

  val routes: HttpRoutes[IO] =
    new AdminSettingsRoutes(
      dir,
      factors,
      tokens,
      apps,
      auditStore,
      keys,
      policies,
      audit,
      settings,
      auth,
      cfg
    ).routes <+>
      new AdminUserRoutes(
        dir,
        factors,
        sessions,
        tokens,
        apps,
        fedStore,
        me,
        login,
        policies,
        audit,
        domains,
        auth,
        cfg
      ).routes <+>
      new AdminGroupRoutes(dir, policies, audit, auth).routes <+>
      new AdminAppRoutes(dir, apps, updates, login, claims, audit, icons, auth, cfg).routes <+>
      new AdminFederationRoutes(factors, fedStore, fed, audit, box, auth).routes <+>
      new AdminAuditRoutes(auditStore, audit, auth).routes
}

/** 管理者を増やす変更の確かめ（利用者・グループの管理で共通）. */
final class AdminGrants(dir: Directory) {

  /**
   * 管理者を増やす変更（管理者にする・管理者になるグループに入れる・グループを管理者にする）は画面からだけ.
   * admin のトークンが漏れても、管理者を作って画面専用の操作（他人のパスワードの設定など）に届かないようにする.
   */
  def allowed(p: Principal, isAdmin: Boolean, groupIds: List[UUID]): IO[Boolean] =
    if p.via.isInstanceOf[Via.Web] then IO.pure(true)
    else if isAdmin then IO.pure(false)
    else dir.grantsAdmin(groupIds).map(!_)

  /** allowed でなければ、AdminGrantUiOnly で止める（応答は共通のエラー処理が作る）. */
  def need(p: Principal, isAdmin: Boolean, groupIds: List[UUID]): IO[Unit] =
    allowed(p, isAdmin, groupIds).flatMap(ok =>
      IO.raiseUnless(ok)(sbirds.shared.AppError(ErrorCode.AdminGrantUiOnly))
    )
}
