package sruru.db

import sbirds.db.*
import cats.effect.*
import cats.syntax.all.*
import doobie.*
import doobie.implicits.*
import doobie.postgres.implicits.*

import java.time.Instant

final class MailStore(xa: Transactor[IO]) extends TxStore(xa) {

  def enqueue(to: String, subject: String, body: String, html: Option[String]): IO[Unit] =
    tx(sql"insert into mail_outbox (to_addr, subject, body, html) values ($to, $subject, $body, $html)".update.run.void)

  /** 送る時刻になったメールを1件ずつ send で送る（ほかのノードとは重ならない）. */
  def process(limit: Int)(send: OutMail => IO[OutboxResult]): IO[Int] =
    processEach(
      sql"""select id, to_addr, subject, body, html, attempts from mail_outbox where sent_at is null and next_at <= now() and attempts < 10
            order by id limit $limit for update skip locked""".query[OutMail].to[List]
    )(send) {
      (m, r) =>
        r match {
          // 送ったら本文を消す（パスワード・コード・リンクを DB に残さない. 宛先・件名は記録として 30 日残す）
          case OutboxResult.Sent =>
            sql"update mail_outbox set sent_at = now(), error = null, body = '', html = null where id = ${m.id}".update.run
          case OutboxResult.Skip(e) =>
            sql"update mail_outbox set sent_at = now(), error = $e, body = '', html = null where id = ${m.id}".update.run
          case OutboxResult.Retry(e) =>
            val secs = Outbox.backoffSeconds(m.attempts)
            // 最後の試行でも送れなければ、もう送らないので本文を消す（パスワード・リンクを DB に残さない）
            sql"""update mail_outbox set attempts = attempts + 1, error = ${e.take(
                500
              )}, next_at = now() + make_interval(secs => $secs),
                    body = case when attempts + 1 >= 10 then '' else body end,
                    html = case when attempts + 1 >= 10 then null else html end
                where id = ${m.id}""".update.run
        }
    }

  def purge(before: Instant): IO[Int] =
    tx(sql"delete from mail_outbox where created_at < $before and (sent_at is not null or attempts >= 10)".update.run)
}
