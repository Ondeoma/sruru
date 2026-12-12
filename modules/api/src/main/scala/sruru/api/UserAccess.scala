package sruru.api

import cats.effect.*
import cats.syntax.all.*
import sruru.core.*
import sruru.db.*

import java.util.UUID

/** アプリを使えなくなった理由（知らせの user-revoked と、照らし合わせの API の reason）. */
enum RevokeReason(val value: String) {
  case Disabled extends RevokeReason("disabled")
  case AccessRemoved extends RevokeReason("access_removed")
  case ConsentRevoked extends RevokeReason("consent_revoked")
  case Deleted extends RevokeReason("deleted")
}

/**
 * 利用者がアプリを使えるか. 知らせ（UserUpdateNotifier）と照らし合わせの API（POST /api/directory/status）で同じ条件にする
 * （トークンの発行と同じ: 有効で、アクセスを制限したアプリなら許したグループにいて、同意を求めるアプリなら同意がある）.
 */
final class UserAccess(apps: AppStore, groups: GroupStore) {

  /** 1人分. 使えるなら所属と渡してよいスコープ、使えないなら理由. */
  def check(u: User, app: Application, c: OidcClientConfig): IO[Either[RevokeReason, (Membership, Set[String])]] =
    (accessGroups(app), groups.membership(u.id), consentsOf(app, c, List(u.id))).mapN((gs, m, cs) =>
      UserAccess.decide(u, app, c, gs, m, cs.get(u.id)).map(m -> _)
    )

  /** 何人分かをまとめて（所属・同意はまとめて読む）. */
  def checkMany(us: List[User],
                app: Application,
                c: OidcClientConfig): IO[Map[UUID, Either[RevokeReason, Set[String]]]] =
    (accessGroups(app), groups.memberships(us.map(_.id)), consentsOf(app, c, us.map(_.id))).mapN((gs, ms, cs) =>
      us.map(u =>
        u.id -> UserAccess.decide(u, app, c, gs, ms.getOrElse(u.id, Membership(Nil)), cs.get(u.id))
      ).toMap
    )

  private def accessGroups(app: Application): IO[List[UUID]] =
    if app.restrictAccess then apps.accessGroups(app.id) else IO.pure(Nil)

  private def consentsOf(app: Application, c: OidcClientConfig, ids: List[UUID]): IO[Map[UUID, List[String]]] =
    if c.consent == "explicit" then apps.consentsOf(app.id, ids) else IO.pure(Map.empty)
}

object UserAccess {

  /** 判定. 理由は、無効 → アクセスの取り消し → 同意の取り消しの順に見る. */
  def decide(u: User,
             app: Application,
             c: OidcClientConfig,
             accessGroups: List[UUID],
             m: Membership,
             consent: Option[List[String]]): Either[RevokeReason, Set[String]] =
    if u.disabled then Left(RevokeReason.Disabled)
    else if app.restrictAccess && !accessGroups.exists(m.ids.contains) then Left(RevokeReason.AccessRemoved)
    else if c.consent != "explicit" then Right(c.scopes.toSet)
    else consent.map(_.toSet.intersect(c.scopes.toSet)).toRight(RevokeReason.ConsentRevoked)
}
