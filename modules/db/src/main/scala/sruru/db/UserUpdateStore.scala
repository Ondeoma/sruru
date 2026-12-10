package sruru.db

import sbirds.db.*
import cats.effect.*
import cats.syntax.all.*
import doobie.*
import doobie.implicits.*
import doobie.postgres.implicits.*

import java.util.UUID

/** 知らせの送信待ちの1件. domain: その利用者がそのアプリを使ったときのホスト名（分からなければ、そのアプリでいちばん多いもの）. */
final case class PendingUserUpdate(appId: UUID, userId: UUID, attempts: Int, domain: String)

/** 利用者の情報が変わったことの、アプリへの知らせの送信待ち（user_update_outbox）. */
final class UserUpdateStore(xa: Transactor[IO]) extends TxStore(xa) {

  /** 送る時刻になった知らせを1件ずつ send で送る（ほかのノードとは重ならない）. 送れた・送らないものは消す. */
  def process(limit: Int)(send: PendingUserUpdate => IO[OutboxResult]): IO[Int] =
    processEach(
      // ホスト名が分からない利用の記録（ドメインを足す前の分）は、ほかの人がそのアプリをいちばん多く使ったホスト名にする
      // （アプリが知っている issuer. 既定のホスト名の issuer では、アプリに受け付けてもらえない）
      sql"""select o.app_id, o.user_id, o.attempts,
              coalesce(nullif(u.domain, ''),
                (select x.domain from app_usage x where x.app_id = o.app_id and x.domain <> ''
                  group by x.domain order by count(*) desc, x.domain limit 1),
                '')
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

  /** その利用者が使っていて、知らせる先のあるアプリへの知らせを積む（同じ取引の中で. ユーザーの保存と一緒に）. */
  def enqueue(userIds: List[UUID]): ConnectionIO[Unit] =
    userIds.distinct.traverse_(id =>
      sql"""insert into user_update_outbox (app_id, user_id)
            select u.app_id, u.user_id from app_usage u join oidc_clients c on c.app_id = u.app_id
            where u.user_id = $id and c.user_update_uri is not null
            on conflict (app_id, user_id) do update set attempts = 0, next_at = now(), error = null""".update.run
    )
}
