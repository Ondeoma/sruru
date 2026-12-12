package sruru.db

import sbirds.db.*
import cats.effect.*
import cats.syntax.all.*
import doobie.*
import doobie.implicits.*
import doobie.postgres.implicits.*

import java.util.UUID

/**
 * 知らせの送信待ちの1件. domain: その利用者がそのアプリを使ったときのホスト名（分からなければ、そのアプリでいちばん多いもの）.
 * sub: 積んだときの、そのアプリでの sub（利用者を消したあとに送るため. 積む前の版の分は None）.
 */
final case class PendingUserUpdate(appId: UUID, userId: UUID, attempts: Int, domain: String, sub: Option[String] = None)

/** 利用者の情報が変わった・使えなくなったことの、アプリへの知らせの送信待ち（user_update_outbox）. */
final class UserUpdateStore(xa: Transactor[IO]) extends TxStore(xa) {

  /** 送る時刻になった知らせを1件ずつ send で送る（ほかのノードとは重ならない）. 送れた・送らないものは消す. */
  def process(limit: Int)(send: PendingUserUpdate => IO[OutboxResult]): IO[Int] =
    processEach(
      // ホスト名は積んだときに控えたもの. 控えの無い分（控える前の版で積んだ分）は利用の記録から.
      // それも分からなければ、ほかの人がそのアプリをいちばん多く使ったホスト名にする
      // （アプリが知っている issuer. 既定のホスト名の issuer では、アプリに受け付けてもらえない）
      sql"""select o.app_id, o.user_id, o.attempts,
              coalesce(nullif(o.domain, ''), nullif(u.domain, ''),
                (select x.domain from app_usage x where x.app_id = o.app_id and x.domain <> ''
                  group by x.domain order by count(*) desc, x.domain limit 1),
                ''),
              o.sub
            from user_update_outbox o
              left join app_usage u on u.user_id = o.user_id and u.app_id = o.app_id
            where o.next_at <= now() and o.attempts < ${UserUpdateStore.MaxAttempts}
            order by o.next_at limit $limit for update of o skip locked""".query[PendingUserUpdate].to[List]
    )(send) {
      (p, r) =>
        r match {
          case OutboxResult.Sent | OutboxResult.Skip(_) =>
            sql"delete from user_update_outbox where app_id = ${p.appId} and user_id = ${p.userId}".update.run
          case OutboxResult.Retry(e) =>
            val secs = Outbox.backoffSeconds(p.attempts)
            sql"""update user_update_outbox set attempts = attempts + 1, error = ${e.take(500)},
                    next_at = now() + make_interval(secs => $secs)
                  where app_id = ${p.appId} and user_id = ${p.userId}""".update.run
        }
    }
}

object UserUpdateStore {

  /** 送り直す回数の上限（間は 30 秒から倍々で最大 1 時間. 10 回でおよそ 5 時間）. 超えたら、次に変わるまで送らない */
  val MaxAttempts = 10

  /** その利用者たちが使っていて、知らせる先のあるアプリへの知らせを積む（同じ取引の中で. ユーザーの保存と一緒に）. */
  def enqueue(userIds: List[UUID]): ConnectionIO[Int] =
    if userIds.isEmpty then 0.pure[ConnectionIO] else insert(fr"u.user_id = any(${userIds.distinct.toArray})")

  /** 1つのアプリへの知らせを積む（同意の取り消し）. */
  def enqueueApp(userId: UUID, appId: UUID): ConnectionIO[Int] =
    insert(fr"u.user_id = $userId and u.app_id = $appId")

  /** そのアプリを使った人すべての知らせを積む（アクセスの制限・許すグループの変更）. 1つの文で積む. */
  def enqueueAppUsers(appId: UUID): ConnectionIO[Int] =
    insert(fr"u.app_id = $appId")

  /**
   * グループ（groupIds のどれか）への出入りで使えるかが変わりうる知らせを積む. 対象は userIds が使った、
   * アクセスを制限していて、そのグループか祖先のグループを許したアプリだけ（子グループのメンバーは親のメンバーでもある）.
   */
  def enqueueAccess(groupIds: List[UUID], userIds: List[UUID]): ConnectionIO[Int] =
    if groupIds.isEmpty || userIds.isEmpty then 0.pure[ConnectionIO]
    else insert(fr"u.user_id = any(${userIds.distinct.toArray}) and" ++ accessApps(groupIds.distinct))

  /** グループ（子グループを含む）のメンバー全員の、そのグループへの出入りの知らせを積む（グループの削除・親の変更）. */
  def enqueueGroupMembers(groupId: UUID): ConnectionIO[Int] =
    insert(
      fr"""u.user_id in (with recursive down(id) as (select $groupId
              union select p.group_id from group_parents p join down on p.parent_id = down.id)
            select m.user_id from group_members m where m.group_id in (select id from down)
            union select d.user_id from group_dynamic_members d where d.group_id in (select id from down)) and""" ++
        accessApps(List(groupId))
    )

  /** アクセスを制限していて、groupIds のどれか（か、その祖先）を許したアプリ. */
  private def accessApps(groupIds: List[UUID]): Fragment =
    fr"""u.app_id in (select ag.app_id from application_groups ag join applications a on a.id = ag.app_id
          where a.restrict_access and ag.group_id in (with recursive up(id) as (select unnest(${groupIds.toArray})
              union select p.parent_id from group_parents p join up on p.group_id = up.id)
            select id from up))"""

  /**
   * 積む. 利用の記録（app_usage）があり、知らせる先のあるアプリの分だけ. そのアプリでの sub（Claims.sub と同じ作り方）と
   * 使ったホスト名を控える（利用者を消すと利用の記録も消えるため）. 積み直したら回数を戻してすぐ送る.
   */
  private def insert(where: Fragment): ConnectionIO[Int] =
    (fr"""insert into user_update_outbox (app_id, user_id, sub, domain)
          select u.app_id, u.user_id,
            case c.sub_mode when 'username' then x.username
              when 'email' then coalesce(x.verified_email, x.id::text) else x.id::text end,
            u.domain
          from app_usage u join oidc_clients c on c.app_id = u.app_id join users x on x.id = u.user_id
          where c.user_update_uri is not null and""" ++ where ++
      fr"""on conflict (app_id, user_id) do update set attempts = 0, next_at = now(), error = null,
            sub = excluded.sub, domain = excluded.domain""").update.run
}
