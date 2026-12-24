package sruru.db

import sbirds.db.*
import sbirds.shared.AppError

import cats.effect.*
import cats.syntax.all.*
import doobie.*
import doobie.implicits.*
import doobie.postgres.implicits.*
import sruru.core.*

import java.time.Instant
import java.util.UUID

/** アプリケーション（OIDC・OAuth2・SAML）・クレームの対応・利用できるグループ・同意. */
final class AppStore(xa: Transactor[IO], site: IO[Option[UUID]] = IO.pure(None)) extends TxStore(xa) {

  /**
   * ドメインの上書き（名前・説明・ロゴ・有効・ポータルに出す）を反映して読む AppStore. site はこの要求のドメインの ID.
   * ポータル・ログイン・認可はこれを使い、管理画面（元の値を編集する）・アプリからの API は元の AppStore を使う.
   */
  def atSite(site: IO[Option[UUID]]): AppStore = new AppStore(xa, site)

  private val appCols =
    fr"""a.id, a.slug, coalesce(d.name, a.name), coalesce(d.description, a.description), a.protocol,
    coalesce(d.enabled, a.enabled), a.launch_url, coalesce(d.show_in_portal, a.show_in_portal), a.icon_updated_at,
    a.require_mfa, a.ip_allow, a.restrict_access, a.created_at, a.updated_at, d.logo, a.mcp_resource, a.avatar_sync,
    a.directory_users, a.directory_groups"""
  private def appFrom(dom: Option[UUID]): Fragment =
    fr"from applications a left join application_domain_overrides d on d.app_id = a.id and d.domain_id = $dom"

  /** この要求のドメインで読む. */
  private def atSiteTx[A](q: Option[UUID] => ConnectionIO[A]): IO[A] = site.flatMap(d => tx(q(d)))
  private def selectApp(d: Option[UUID], where: Fragment): Query0[Application] =
    (fr"select" ++ appCols ++ appFrom(d) ++ where).query[Application]
  def all: IO[List[Application]] = atSiteTx(selectApp(_, fr"order by lower(coalesce(d.name, a.name)), a.slug").to[List])
  def find(id: UUID): IO[Option[Application]] = atSiteTx(selectApp(_, fr"where a.id = $id").option)

  /** 利用者が並べ替えたポータルの順（なければ空）. */
  def appOrder(userId: UUID): IO[List[UUID]] =
    tx(sql"select app_ids from user_app_order where user_id = $userId".query[List[UUID]].option.map(_.getOrElse(Nil)))

  def setAppOrder(userId: UUID, appIds: List[UUID]): IO[Unit] = tx(
    sql"""insert into user_app_order (user_id, app_ids) values ($userId, ${appIds.toArray})
          on conflict (user_id) do update set app_ids = excluded.app_ids, updated_at = now()""".update.run.void
  )

  def clearAppOrder(userId: UUID): IO[Unit] =
    tx(sql"delete from user_app_order where user_id = $userId".update.run.void)
  def bySlug(slug: String): IO[Option[Application]] =
    atSiteTx(selectApp(_, fr"where a.slug = $slug").option)

  /** MCP のリソースの URL（McpResource.normalize した値）のアプリ. */
  def byMcpResource(resource: String): IO[Option[Application]] =
    atSiteTx(selectApp(_, fr"where a.mcp_resource = $resource").option)

  def create(a: Application,
             oidc: Option[OidcClientConfig],
             saml: Option[SamlConfig]): IO[Either[AppError, Application]] = tx(
    conflict(a).flatMap {
      case Some(e) => fail(e)
      case None =>
        sql"""insert into applications (id, slug, name, description, protocol, enabled, launch_url, show_in_portal, require_mfa, ip_allow, restrict_access, mcp_resource, avatar_sync,
                directory_users, directory_groups)
              values (${a.id}, ${a.slug}, ${a.name}, ${a.description}, ${a.protocol}, ${a.enabled}, ${a.launchUrl}, ${a.showInPortal},
                ${a.requireMfa}, ${a.ipAllow.toArray}, ${a.restrictAccess}, ${a.mcpResource}, ${a.avatarSync},
                ${a.directoryUsers}, ${a.directoryGroups})""".update.run *>
          oidc.traverse_(insertOidc) *> saml.traverse_(insertSaml) *>
          selectApp(None, fr"where a.id = ${a.id}").unique.map(Right(_))
    }
  )

  def save(a: Application): IO[Either[AppError, Application]] = tx(
    conflict(a).flatMap {
      case Some(e) => fail(e)
      case None =>
        // アクセスの制限を切り替えたら、使った人みんなへ知らせる（使えなくなった・使えるようになった）
        sql"select restrict_access from applications where id = ${a.id}".query[Boolean].option.flatMap(before =>
          UserUpdateStore.enqueueAppUsers(a.id).whenA(before.exists(_ != a.restrictAccess))
        ) *>
          sql"""update applications set slug = ${a.slug}, name = ${a.name}, description = ${a.description}, enabled = ${a.enabled},
                launch_url = ${a.launchUrl}, show_in_portal = ${a.showInPortal}, require_mfa = ${a.requireMfa}, ip_allow = ${a.ipAllow.toArray},
                restrict_access = ${a.restrictAccess}, mcp_resource = ${a.mcpResource}, avatar_sync = ${a.avatarSync},
                directory_users = ${a.directoryUsers}, directory_groups = ${a.directoryGroups}, updated_at = now() where id = ${a.id}""".update.run *>
          selectApp(None, fr"where a.id = ${a.id}").option.map(_.toRight(AppError(ErrorCode.AppNotFound)))
    }
  )

  /** ほかのアプリと重なってはいけない値（スラッグ・MCP のリソースの URL）が重なっていれば、そのエラー. */
  private def conflict(a: Application): ConnectionIO[Option[AppError]] =
    sql"select exists(select 1 from applications where slug = ${a.slug} and id <> ${a.id})".query[Boolean].unique
      .flatMap {
        case true => Option(AppError(ErrorCode.AppSlugTaken, s"スラッグ「${a.slug}」は使われています")).pure[ConnectionIO]
        case false => a.mcpResource.flatTraverse(r =>
            sql"select exists(select 1 from applications where mcp_resource = $r and id <> ${a.id})".query[Boolean]
              .unique.map(Option.when(_)(AppError(ErrorCode.AppMcpResourceTaken)))
          )
      }

  def delete(id: UUID): IO[Boolean] = tx(sql"delete from applications where id = $id".update.run.map(_ > 0))

  // ------------------------------------------------------------------ OIDC

  private val oidcCols =
    fr"""o.app_id, o.client_id, o.secret_hash, o.redirect_uris, o.post_logout_redirect_uris, o.grant_types, o.scopes,
    o.consent, o.sub_mode, o.signing_alg, o.access_token_ttl, o.id_token_ttl, o.refresh_token_ttl, o.include_groups, o.backchannel_logout_uri, o.include_app_names, o.magic_links, o.user_update_uri"""

  private def insertOidc(o: OidcClientConfig): ConnectionIO[Int] =
    sql"""insert into oidc_clients (app_id, client_id, secret_hash, redirect_uris, post_logout_redirect_uris, grant_types, scopes, consent,
            sub_mode, signing_alg, access_token_ttl, id_token_ttl, refresh_token_ttl, include_groups, backchannel_logout_uri, include_app_names, magic_links, user_update_uri)
          values (${o.appId}, ${o.clientId}, ${o.secretHash}, ${o.redirectUris.toArray}, ${o.postLogoutRedirectUris.toArray}, ${o.grantTypes.toArray},
            ${o.scopes.toArray}, ${o.consent}, ${o.subMode}, ${o.signingAlg}, ${o.accessTokenTtl}, ${o.idTokenTtl}, ${o.refreshTokenTtl},
            ${o.includeGroups}, ${o.backchannelLogoutUri}, ${o.includeAppNames}, ${o.magicLinks}, ${o.userUpdateUri})""".update.run

  def oidc(appId: UUID): IO[Option[OidcClientConfig]] =
    tx((fr"select" ++ oidcCols ++ fr"from oidc_clients o where o.app_id = $appId").query[OidcClientConfig].option)

  def allOidc: IO[List[OidcClientConfig]] =
    tx((fr"select" ++ oidcCols ++ fr"from oidc_clients o").query[OidcClientConfig].to[List])

  def byClientId(clientId: String): IO[Option[(Application, OidcClientConfig)]] = atSiteTx(d =>
    (fr"select" ++ appCols ++ fr"," ++
      oidcCols ++ appFrom(d) ++ fr"join oidc_clients o on o.app_id = a.id where o.client_id = $clientId").query[(
      Application,
      OidcClientConfig
    )].option
  )

  def saveOidc(o: OidcClientConfig): IO[Either[AppError, Unit]] = tx(
    sql"select exists(select 1 from oidc_clients where client_id = ${o.clientId} and app_id <> ${o.appId})".query[
      Boolean
    ].unique.flatMap {
      case true => fail(AppError(ErrorCode.ClientIdTaken, s"クライアント ID「${o.clientId}」は使われています"))
      case false =>
        sql"""update oidc_clients set client_id = ${o.clientId}, redirect_uris = ${o.redirectUris.toArray},
                post_logout_redirect_uris = ${o.postLogoutRedirectUris.toArray}, grant_types = ${o.grantTypes.toArray}, scopes = ${o.scopes.toArray},
                consent = ${o.consent}, sub_mode = ${o.subMode}, signing_alg = ${o.signingAlg}, access_token_ttl = ${o.accessTokenTtl},
                id_token_ttl = ${o.idTokenTtl}, refresh_token_ttl = ${o.refreshTokenTtl}, include_groups = ${o.includeGroups},
                backchannel_logout_uri = ${o.backchannelLogoutUri}, include_app_names = ${o.includeAppNames},
                magic_links = ${o.magicLinks}, user_update_uri = ${o.userUpdateUri}
              where app_id = ${o.appId}""".update.run.as(Right(()))
    }
  )

  /** クライアントシークレットを変える（None なら公開クライアント）. */
  def setSecret(appId: UUID, hash: Option[Array[Byte]]): IO[Unit] =
    tx(sql"update oidc_clients set secret_hash = $hash where app_id = $appId".update.run.void)

  // ------------------------------------------------------------------ SAML

  private val samlCols =
    fr"""s.app_id, s.entity_id, s.acs_url, s.acs_binding, s.slo_url, s.name_id_format, s.name_id_expr, s.sign_response,
    s.sign_assertion, s.sp_certificate, s.want_signed_requests, s.session_ttl"""

  private def insertSaml(s: SamlConfig): ConnectionIO[Int] =
    sql"""insert into saml_providers (app_id, entity_id, acs_url, acs_binding, slo_url, name_id_format, name_id_expr, sign_response,
            sign_assertion, sp_certificate, want_signed_requests, session_ttl)
          values (${s.appId}, ${s.entityId}, ${s.acsUrl}, ${s.acsBinding}, ${s.sloUrl}, ${s.nameIdFormat}, ${s.nameIdExpr}, ${s.signResponse},
            ${s.signAssertion}, ${s.spCertificate}, ${s.wantSignedRequests}, ${s.sessionTtl})""".update.run

  def saml(appId: UUID): IO[Option[SamlConfig]] =
    tx((fr"select" ++ samlCols ++ fr"from saml_providers s where s.app_id = $appId").query[SamlConfig].option)

  def allSaml: IO[List[SamlConfig]] =
    tx((fr"select" ++ samlCols ++ fr"from saml_providers s").query[SamlConfig].to[List])

  def byEntityId(entityId: String): IO[Option[(Application, SamlConfig)]] = atSiteTx(d =>
    (fr"select" ++ appCols ++ fr"," ++
      samlCols ++ appFrom(d) ++ fr"join saml_providers s on s.app_id = a.id where s.entity_id = $entityId").query[(
      Application,
      SamlConfig
    )].option
  )

  def saveSaml(s: SamlConfig): IO[Either[AppError, Unit]] = tx(
    sql"select exists(select 1 from saml_providers where entity_id = ${s.entityId} and app_id <> ${s.appId})".query[
      Boolean
    ].unique.flatMap {
      case true => fail(AppError(ErrorCode.EntityIdTaken, s"エンティティ ID「${s.entityId}」は使われています"))
      case false =>
        sql"""update saml_providers set entity_id = ${s.entityId}, acs_url = ${s.acsUrl}, acs_binding = ${s.acsBinding}, slo_url = ${s.sloUrl},
                name_id_format = ${s.nameIdFormat}, name_id_expr = ${s.nameIdExpr}, sign_response = ${s.signResponse},
                sign_assertion = ${s.signAssertion}, sp_certificate = ${s.spCertificate}, want_signed_requests = ${s.wantSignedRequests},
                session_ttl = ${s.sessionTtl}
              where app_id = ${s.appId}""".update.run.as(Right(()))
    }
  )

  // ------------------------------------------------------------------ 対応・グループ・アイコン

  def mappings(appId: UUID): IO[List[AttrMapping]] = tx(
    sql"select id, app_id, name, expression, scope, friendly_name, multi, sort from attribute_mappings where app_id = $appId order by sort, name".query[
      AttrMapping
    ].to[List]
  )

  def setMappings(appId: UUID, ms: List[AttrMapping]): IO[Unit] = tx(
    sql"delete from attribute_mappings where app_id = $appId".update.run *>
      ms.zipWithIndex.traverse_ {
        (m, i) =>
          sql"""insert into attribute_mappings (id, app_id, name, expression, scope, friendly_name, multi, sort)
              values (${UUID.randomUUID()}, $appId, ${m.name}, ${m.expression}, ${m.scope}, ${m.friendlyName}, ${m.multi}, $i)""".update.run
      }
  )

  def accessGroups(appId: UUID): IO[List[UUID]] =
    tx(sql"select group_id from application_groups where app_id = $appId".query[UUID].to[List])

  def allMappings: IO[Map[UUID, List[AttrMapping]]] = tx(
    sql"select id, app_id, name, expression, scope, friendly_name, multi, sort from attribute_mappings order by sort, name"
      .query[AttrMapping].to[List].map(_.groupBy(_.appId))
  )

  def allAccessGroups: IO[Map[UUID, List[UUID]]] =
    tx(sql"select app_id, group_id from application_groups".query[(UUID, UUID)].to[List].map(_.groupMap(_._1)(_._2)))

  /** アクセスを許すグループを置き換える. 変わって、アクセスを制限しているなら、使った人みんなへ知らせる. */
  def setAccessGroups(appId: UUID, ids: List[UUID]): IO[Unit] =
    tx(sql"select group_id from application_groups where app_id = $appId".query[UUID].to[List].flatMap(before =>
      (
        sql"delete from application_groups where app_id = $appId".update.run *> ids.distinct.traverse_(g =>
          sql"insert into application_groups (app_id, group_id) values ($appId, $g)".update.run
        ) *>
          sql"select restrict_access from applications where id = $appId".query[Boolean].option.flatMap(r =>
            UserUpdateStore.enqueueAppUsers(appId).whenA(r.contains(true))
          )
      ).whenA(before.toSet != ids.toSet)
    ))

  // ------------------------------------------------------------------ ドメインごとの上書き

  /** この要求のドメインで、無効か、ポータルに出さないと上書きしたアプリ（同意の一覧などにも出さない）. */
  def hiddenAtSite: IO[Set[UUID]] = atSiteTx(d =>
    sql"""select app_id from application_domain_overrides
          where domain_id = $d and (enabled = false or show_in_portal = false)""".query[UUID].to[List].map(_.toSet)
  )

  /** 上書きの一覧（ドメインのホスト名の順）. */
  def domainOverrides(appId: UUID): IO[List[AppDomainOverride]] = tx(
    sql"""select o.domain_id, m.host, o.name, o.description, o.logo, o.enabled, o.show_in_portal
          from application_domain_overrides o join domains m on m.id = o.domain_id
          where o.app_id = $appId order by m.host""".query[AppDomainOverride].to[List]
  )

  /** 上書きを置き換える. 登録のないドメインがあれば何も変えずに false. */
  def setDomainOverrides(appId: UUID, items: List[AppDomainOverride]): IO[Boolean] = {
    val ids = items.map(_.domainId).distinct
    tx(sql"select count(*) from domains where id = any(${ids.toArray})".query[Int].unique.flatMap { n =>
      if (n != ids.size) false.pure[ConnectionIO]
      else
        sql"delete from application_domain_overrides where app_id = $appId".update.run *>
          items.distinctBy(_.domainId).traverse_(o =>
            sql"""insert into application_domain_overrides (app_id, domain_id, name, description, logo, enabled, show_in_portal)
                  values ($appId, ${o.domainId}, ${o.name}, ${o.description}, ${o.logo}, ${o.enabled}, ${o.showInPortal})""".update.run
          ).as(true)
    })
  }

  // ------------------------------------------------------------------ グループごとの表示名・ロゴ

  /** 上書きの一覧（グループの ID・グループの名前・表示名・ロゴの ID）. */
  def groupNames(appId: UUID): IO[List[(UUID, String, Option[String], Option[String])]] = tx(
    sql"""select n.group_id, g.name, n.name, n.logo from application_group_names n join groups g on g.id = n.group_id
          where n.app_id = $appId order by g.priority desc, lower(g.name)"""
      .query[(UUID, String, Option[String], Option[String])].to[List]
  )

  /** 上書きを置き換える（グループ・表示名・ロゴの ID）. */
  def setGroupNames(appId: UUID, items: List[(UUID, Option[String], Option[String])]): IO[Unit] =
    tx(sql"delete from application_group_names where app_id = $appId".update.run *>
      items.distinctBy(_._1).traverse_((g, n, l) =>
        sql"insert into application_group_names (app_id, group_id, name, logo) values ($appId, $g, $n, $l)".update.run
      ))

  /** 所属するグループ（groupIds）で決まるアプリケーションの表示名（上書きがあるものだけ. 優先度の大きいグループのもの）. */
  def displayNames(groupIds: Set[UUID]): IO[Map[UUID, String]] =
    if (groupIds.isEmpty) IO.pure(Map.empty)
    else
      tx(
        sql"""select distinct on (n.app_id) n.app_id, n.name from application_group_names n join groups g on g.id = n.group_id
              where n.group_id = any(${groupIds.toArray}) and coalesce(n.name, '') <> ''
              order by n.app_id, g.priority desc, lower(g.name)"""
          .query[(UUID, String)].to[List].map(_.toMap)
      )

  /** 所属するグループで決まるアプリケーションのロゴ（上書きがあるものだけ. brand_logos の ID）. */
  def displayLogos(groupIds: Set[UUID]): IO[Map[UUID, String]] =
    if (groupIds.isEmpty) IO.pure(Map.empty)
    else
      tx(
        sql"""select distinct on (n.app_id) n.app_id, n.logo from application_group_names n join groups g on g.id = n.group_id
              where n.group_id = any(${groupIds.toArray}) and n.logo is not null
              order by n.app_id, g.priority desc, lower(g.name)"""
          .query[(UUID, String)].to[List].map(_.toMap)
      )

  def icon(appId: UUID): IO[Option[(Array[Byte], String)]] =
    tx(sql"select icon, icon_type from applications where id = $appId and icon is not null".query[(
      Array[Byte],
      String
    )].option)

  def setIcon(appId: UUID, data: Option[(Array[Byte], String)]): IO[Unit] = tx(
    sql"""update applications set icon = ${data.map(_._1)}, icon_type = ${data.map(_._2)}, icon_updated_at = ${data.map(
        _ => Instant.now()
      )}
          where id = $appId""".update.run.void
  )

  // ------------------------------------------------------------------ 同意

  def consent(userId: UUID, appId: UUID): IO[Option[List[String]]] =
    tx(sql"select scopes from consents where user_id = $userId and app_id = $appId".query[List[String]].option)

  /** 複数の利用者の、そのアプリへの同意（同意の無い人は入らない）. */
  def consentsOf(appId: UUID, userIds: List[UUID]): IO[Map[UUID, List[String]]] =
    if userIds.isEmpty then IO.pure(Map.empty)
    else
      tx(sql"select user_id, scopes from consents where app_id = $appId and user_id = any(${userIds.distinct.toArray})"
        .query[(UUID, List[String])].to[List].map(_.toMap))

  def putConsent(userId: UUID, appId: UUID, scopes: List[String]): IO[Unit] = tx(
    sql"""insert into consents (user_id, app_id, scopes) values ($userId, $appId, ${scopes.distinct.toArray})
          on conflict (user_id, app_id) do update set scopes = excluded.scopes, created_at = now()""".update.run.void
  )

  def consents(userId: UUID): IO[List[(UUID, List[String], Instant)]] =
    tx(sql"select app_id, scopes, created_at from consents where user_id = $userId".query[(
      UUID,
      List[String],
      Instant
    )].to[List])

  /** 同意を取り消す. 取り消したら、そのアプリへ知らせる（同意を求めるアプリでは user-revoked になる）. */
  def deleteConsent(userId: UUID, appId: UUID): IO[Boolean] =
    tx(sql"delete from consents where user_id = $userId and app_id = $appId".update.run
      .flatTap(n => UserUpdateStore.enqueueApp(userId, appId).whenA(n > 0)).map(_ > 0))

  // ------------------------------------------------------------------ 利用の記録（解約のときの判断に使う）

  /** アプリへのログイン（認可）を記録する. domain: そのホスト名（利用者の情報が変わったときの知らせの iss に使う）. */
  def touchUsage(userId: UUID, appId: UUID, domain: String): IO[Unit] =
    tx(sql"""insert into app_usage (user_id, app_id, domain) values ($userId, $appId, $domain)
          on conflict (user_id, app_id) do update set last_at = now(), domain = excluded.domain""".update.run.void)

  /**
   * except 以外で、つながりのあるアプリ（利用の記録・同意・失効していないリフレッシュトークン・連携）.
   * アプリを解約したとき、ユーザーを消してよいかの判断に使う.
   */
  def otherLinkedApps(userId: UUID, except: UUID): IO[List[UUID]] =
    tx(sql"""select app_id from app_usage where user_id = $userId
          union select app_id from consents where user_id = $userId
          union select app_id from refresh_tokens where user_id = $userId and revoked_at is null and expires_at > now()
          union select c.app_id from oauth_grants g join oidc_clients c on c.client_id = g.client_id
            where g.user_id = $userId and g.expires_at > now()
          except select $except""".query[UUID].to[List])

  /** アプリとのつながり（利用の記録・同意）を外す. トークンの失効は TokenStore・OAuthStore で行う. */
  def unlinkUser(userId: UUID, appId: UUID): IO[Unit] =
    tx(sql"delete from app_usage where user_id = $userId and app_id = $appId".update.run *>
      sql"delete from consents where user_id = $userId and app_id = $appId".update.run.void)
}
