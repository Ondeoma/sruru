package sruru.db

import sbirds.db.*
import cats.effect.*
import cats.syntax.all.*
import doobie.*
import doobie.implicits.*
import doobie.postgres.implicits.*

import java.time.Instant
import java.util.UUID

/**
 * 知らせの送信待ちの1件. domain: その利用者がそのアプリを使ったときのホスト名（分からなければ、そのアプリでいちばん多いもの）.
 * sub: 積んだときの、そのアプリでの sub（利用者を消したあとに送るため. 積む前の版の分は None）.
 */
final case class PendingUserUpdate(appId: UUID, userId: UUID, attempts: Int, domain: String, sub: Option[String] = None)

/**
 * アプリへの知らせの調子（app_notify_health）. failures: 続けて失敗した回数. pausedUntil: この時刻まで送らない.
 * pending: 送信待ちの件数（送り直しの上限に達して止まっているものを含む）.
 */
final case class NotifyHealth(failures: Int,
                              pausedUntil: Option[Instant],
                              lastError: Option[String],
                              lastFailureAt: Option[Instant],
                              pending: Int = 0)

/** 利用者の情報が変わった・使えなくなったことの、アプリへの知らせの送信待ち（user_update_outbox）. */
final class UserUpdateStore(xa: Transactor[IO]) extends TxStore(xa) {

  /**
   * 送る時刻になった知らせを1件ずつ send で送る（ほかのノードとは重ならない）. 送れた・送らないものは消す.
   * 止めているアプリ（続けて失敗したアプリ）の分は送らずに、止める期限まで後ろへずらす（送り直しの回数は数えない）.
   * 送った結果はアプリの調子に数え、止め始めたら onPause に知らせる.
   */
  def process(limit: Int,
              onPause: (UUID, NotifyHealth) => IO[Unit] =
                (_, _) => IO.unit)(send: PendingUserUpdate => IO[OutboxResult])
    : IO[Int] =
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
              and not exists (select 1 from app_notify_health h where h.app_id = o.app_id and h.paused_until > now())
            order by o.next_at limit $limit for update of o skip locked""".query[PendingUserUpdate].to[List]
    )(p =>
      paused(p.appId).ifM(
        IO.pure(None),
        send(p).flatTap {
          case OutboxResult.Sent => succeeded(p.appId)
          case OutboxResult.Retry(e) =>
            failed(p.appId, e).flatMap(h => IO.whenA(h.pausedUntil.isDefined)(onPause(p.appId, h)))
          case OutboxResult.Skip(_) => IO.unit
        }.map(Some(_))
      )
    ) {
      (p, res) =>
        res match {
          // 止めている間は、期限まで後ろへずらす
          case None =>
            sql"""update user_update_outbox set next_at = coalesce(
                    (select h.paused_until from app_notify_health h where h.app_id = ${p.appId}), now() + interval '30 seconds')
                  where app_id = ${p.appId} and user_id = ${p.userId}""".update.run
          case Some(r) => record(p, r)
        }
    }

  private def record(p: PendingUserUpdate, r: OutboxResult): ConnectionIO[Int] =
    r match {
      case OutboxResult.Sent | OutboxResult.Skip(_) =>
        sql"delete from user_update_outbox where app_id = ${p.appId} and user_id = ${p.userId}".update.run
      case OutboxResult.Retry(e) =>
        val secs = Outbox.backoffSeconds(p.attempts)
        sql"""update user_update_outbox set attempts = attempts + 1, error = ${e.take(500)},
                    next_at = now() + make_interval(secs => $secs)
                  where app_id = ${p.appId} and user_id = ${p.userId}""".update.run
    }

  /** このアプリへの知らせを止めているか. */
  def paused(appId: UUID): IO[Boolean] =
    tx(sql"select exists (select 1 from app_notify_health where app_id = $appId and paused_until > now())".query[
      Boolean
    ].unique)

  /** 送れた: 続けての失敗を数え直し、止めるのをやめる. */
  def succeeded(appId: UUID): IO[Unit] =
    tx(sql"""update app_notify_health set failures = 0, paused_until = null, updated_at = now()
             where app_id = $appId and (failures > 0 or paused_until is not null)""".update.run).void

  /** 送れなかった: 続けての失敗を数え、上限に達したら間を延ばしながら止める（止めたら pausedUntil が入る）. */
  def failed(appId: UUID, error: String): IO[NotifyHealth] =
    tx(
      for {
        prev <- sql"select failures from app_notify_health where app_id = $appId for update".query[Int].option
        n = prev.getOrElse(0) + 1
        secs = UserUpdateStore.pauseSeconds(n)
        h <-
          sql"""insert into app_notify_health (app_id, failures, paused_until, last_error, last_failure_at, updated_at)
                   values ($appId, $n, case when $secs > 0 then now() + make_interval(secs => $secs) end,
                     ${error.take(500)}, now(), now())
                   on conflict (app_id) do update set failures = excluded.failures, paused_until = excluded.paused_until,
                     last_error = excluded.last_error, last_failure_at = excluded.last_failure_at, updated_at = now()
                   returning failures, paused_until, last_error, last_failure_at, 0""".query[NotifyHealth].unique
      } yield h
    )

  /** アプリへの知らせの調子と、送信待ちの件数（管理画面）. */
  def health(appId: UUID): IO[NotifyHealth] =
    tx(
      (
        sql"""select failures, paused_until, last_error, last_failure_at from app_notify_health
              where app_id = $appId""".query[(Int, Option[Instant], Option[String], Option[Instant])].option,
        sql"select count(*) from user_update_outbox where app_id = $appId".query[Int].unique
      ).mapN((h, n) =>
        h.fold(NotifyHealth(0, None, None, None, n))((f, p, e, at) => NotifyHealth(f, p, e, at, n))
      )
    )

  /** すぐ再開する: 止めるのをやめ、続けての失敗を数え直し、送信待ち（送り直しの上限に達したものも）をすぐ送る. */
  def resume(appId: UUID): IO[Unit] =
    tx(
      sql"""update app_notify_health set failures = 0, paused_until = null, updated_at = now()
            where app_id = $appId""".update.run *>
        sql"""update user_update_outbox set attempts = 0, next_at = now() where app_id = $appId""".update.run
    ).void
}

object UserUpdateStore {

  /** 送り直す回数の上限（間は 30 秒から倍々で最大 1 時間. 10 回でおよそ 5 時間）. 超えたら、次に変わるまで送らない */
  val MaxAttempts = 10

  /** アプリへの送信が、この回数続けて失敗したら、そのアプリへの知らせを一時的に止める. */
  val PauseAfter = 5

  /** 続けて n 回失敗したときに止める秒数（PauseAfter 回目で 1 分. 以後、失敗のたびに倍にして最大 1 時間. 0 は止めない）. */
  def pauseSeconds(n: Int): Int =
    if n < PauseAfter then 0 else math.min(3600, 60 * (1 << math.min(n - PauseAfter, 6)))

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
   * グループ（groupIds のどれか）への出入りで、使えるか・ID トークンの groups が変わりうる知らせを積む. 対象は userIds が使った、
   * アクセスを制限していて、そのグループか祖先のグループを許したアプリ（子グループのメンバーは親のメンバーでもある）と、
   * groups のクレームを渡すアプリ（groupsApps）.
   */
  def enqueueAccess(groupIds: List[UUID], userIds: List[UUID]): ConnectionIO[Int] =
    if groupIds.isEmpty || userIds.isEmpty then 0.pure[ConnectionIO]
    else insert(fr"u.user_id = any(${userIds.distinct.toArray}) and" ++ affectedApps(groupIds.distinct))

  /** グループ（子グループを含む）のメンバー全員の、そのグループへの出入りの知らせを積む（グループの削除・親の変更）. */
  def enqueueGroupMembers(groupId: UUID): ConnectionIO[Int] =
    insert(
      fr"""u.user_id in (with recursive down(id) as (select $groupId
              union select p.group_id from group_parents p join down on p.parent_id = down.id)
            select m.user_id from group_members m where m.group_id in (select id from down)
            union select d.user_id from group_dynamic_members d where d.group_id in (select id from down)) and""" ++
        affectedApps(List(groupId))
    )

  /** グループへの出入りで知らせるアプリ: アクセスの制限に関わるアプリか、groups のクレームを渡すアプリ. */
  private def affectedApps(groupIds: List[UUID]): Fragment =
    fr"(" ++ accessApps(groupIds) ++ fr"or" ++ groupsApps ++ fr")"

  /**
   * ID トークン・知らせのクレームに groups を入れるアプリ（Claims.build と同じ判定: includeGroups か、groups のスコープを許したもの.
   * 同意を求めるクライアントは、その人が groups に同意したときだけ）. insert の u（app_usage）・c（oidc_clients）を見る.
   */
  private val groupsApps: Fragment =
    fr"""(c.include_groups or ('groups' = any(c.scopes) and (c.consent <> 'explicit' or exists (
          select 1 from consents k where k.user_id = u.user_id and k.app_id = u.app_id and 'groups' = any(k.scopes)))))"""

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
