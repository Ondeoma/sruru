package sruru.db

import sbirds.db.*
import sbirds.shared.AppError

import cats.effect.*
import cats.syntax.all.*
import doobie.*
import doobie.implicits.*
import doobie.postgres.implicits.*
import io.circe.Json
import sruru.core.*

import java.time.Instant
import java.util.UUID

/** 新しいユーザー. */
final case class NewUser(username: String,
                         email: Option[String],
                         name: String,
                         givenName: Option[String] = None,
                         familyName: Option[String] = None,
                         passwordHash: Option[String] = None,
                         mustChangePassword: Boolean = false,
                         isAdmin: Boolean = false,
                         isService: Boolean = false,
                         emailVerified: Boolean = false,
                         attributes: Json = Json.obj(),
                         source: String = "local",
                         externalId: Option[String] = None,
                         pictureUrl: Option[String] = None)

/** ユーザーの一覧の絞り込み. */
final case class UserQuery(q: Option[String] = None,
                           status: Option[String] = None,
                           groupId: Option[UUID] = None,
                           source: Option[String] = None,
                           limit: Int = 50,
                           offset: Int = 0)

/** ユーザー・パスワード・ロック・アイコン. */
final class UserStore(xa: Transactor[IO]) extends TxStore(xa) {
  import Codecs.given

  private val cols =
    fr"""u.id, u.username, u.email, u.email_verified, u.verified_email, u.name, u.given_name, u.family_name, u.password_hash,
    u.password_changed_at, u.must_change_password, u.is_admin, u.is_service, u.disabled, u.locked_until, u.failed_attempts,
    u.attributes, u.avatar_updated_at, u.picture_url, u.source, u.external_id, u.locale, u.zoneinfo, u.phone_number,
    u.created_at, u.updated_at, u.last_login_at"""

  private def select(where: Fragment): Query0[User] = (fr"select" ++ cols ++ fr"from users u" ++ where).query[User]

  def find(id: UUID): IO[Option[User]] = tx(findC(id))
  def findC(id: UUID): ConnectionIO[Option[User]] = select(fr"where u.id = $id").option

  def findMany(ids: List[UUID]): IO[List[User]] =
    if ids.isEmpty then IO.pure(Nil) else tx(select(fr"where u.id = any(${ids.toArray})").to[List])

  /**
   * sub の候補になりうるユーザー（id・ユーザー名・確認済みのアドレスのどれかが当たる人）.
   * 呼ぶ側で、そのクライアントの sub の作り方（Claims.sub）と照らし合わせる.
   */
  def subCandidates(subs: List[String]): IO[List[User]] =
    if subs.isEmpty then IO.pure(Nil)
    else {
      val ids = subs.flatMap(s => scala.util.Try(UUID.fromString(s)).toOption).distinct.toArray
      val lowered = subs.map(_.toLowerCase).distinct.toArray
      tx(select(
        fr"where u.id = any($ids) or lower(u.username) = any($lowered) or lower(u.verified_email) = any($lowered)"
      ).to[List])
    }

  def byUsername(username: String): IO[Option[User]] = tx(select(fr"where lower(u.username) = lower($username)").option)

  def byEmail(email: String): IO[List[User]] = tx(select(fr"where lower(u.email) = lower($email)").to[List])

  /** 確認済みのアドレスがこの値のユーザー（各サービスにこのアドレスで知られている人）. */
  def byVerifiedEmail(email: String): IO[List[User]] =
    tx(select(fr"where lower(u.verified_email) = lower($email)").to[List])

  /** ログインの名前（ユーザー名、またはメールアドレスで1人に決まるとき）. */
  def byLoginName(s: String): IO[Option[User]] =
    byUsername(s).flatMap {
      case Some(u) => IO.pure(Some(u))
      case None if s.contains('@') => byEmail(s).map { case List(u) => Some(u); case _ => None }
      case None => IO.pure(None)
    }

  def byExternal(source: String, externalId: String): IO[Option[User]] =
    tx(select(fr"where u.source = $source and u.external_id = $externalId").option)

  def all: IO[List[User]] = tx(select(fr"order by u.username").to[List])

  def count: IO[Int] = tx(sql"select count(*) from users where not is_service".query[Int].unique)

  /** 概要の画面の数（サービスアカウントを除く人数・無効・ロック中）. */
  def counts(now: Instant): IO[(Int, Int, Int)] = tx(
    sql"""select count(*) filter (where not is_service), count(*) filter (where disabled),
                 count(*) filter (where locked_until > $now) from users""".query[(Int, Int, Int)].unique
  )

  def adminCount: IO[Int] = tx(sql"select count(*) from users where is_admin and not disabled".query[Int].unique)

  def list(q: UserQuery, now: Instant): IO[(List[User], Int)] = {
    val conds = List(
      q.q.map(_.trim).filter(_.nonEmpty).map { s =>
        val like = Sql.containing(s.toLowerCase)
        fr"(lower(u.username) like $like or lower(u.name) like $like or lower(coalesce(u.email, '')) like $like or lower(coalesce(u.external_id, '')) like $like)"
      },
      q.status.collect {
        case "active" => fr"not u.disabled and not u.is_service"
        case "disabled" => fr"u.disabled"
        case "locked" => fr"u.locked_until > $now"
        case "service" => fr"u.is_service"
        case "admin" => fr"u.is_admin"
      },
      q.groupId.map(g =>
        fr"u.id in (select user_id from group_members where group_id = $g union select user_id from group_dynamic_members where group_id = $g)"
      ),
      q.source.map(s => fr"u.source = $s")
    ).flatten
    tx(for {
      rows <-
      (fr"select" ++ cols ++ fr"from users u" ++ Sql.whereAnd(conds) ++
        fr"order by lower(u.username) limit ${q.limit} offset ${q.offset}").query[User].to[List]
      total <- (fr"select count(*) from users u" ++ Sql.whereAnd(conds)).query[Int].unique
    } yield (rows, total))
  }

  /**
   * アプリが共有の相手などを探すための利用者（有効で、サービスアカウントでない人）. groups があれば、そのどれかに
   * （子グループ・動的なメンバーを含めて）所属する人だけ. q はユーザー名・名前・メールアドレスの部分一致.
   */
  def directory(groups: Option[List[UUID]], q: String, limit: Int): IO[List[User]] = {
    val t = q.trim.toLowerCase
    val like = Sql.containing(t)
    val conds = List(
      Some(fr"not u.disabled and not u.is_service"),
      Option.when(t.nonEmpty)(
        fr"(lower(u.username) like $like or lower(u.name) like $like or lower(coalesce(u.email, '')) like $like)"
      ),
      groups.map(gs =>
        fr"""u.id in (with recursive down(id) as (select unnest(${gs.toArray})
                     union select p.group_id from group_parents p join down on p.parent_id = down.id)
                   select user_id from group_members where group_id in (select id from down)
                   union select user_id from group_dynamic_members where group_id in (select id from down))"""
      )
    ).flatten
    tx((fr"select" ++ cols ++ fr"from users u" ++ Sql.whereAnd(conds) ++
      fr"order by lower(u.name), lower(u.username) limit $limit")
      .query[User].to[List])
  }

  def create(n: NewUser): IO[Either[AppError, User]] = {
    val id = UUID.randomUUID()
    val now = Instant.now()
    val verified = n.email.filter(_ => n.emailVerified)
    tx(
      // ほかの人のメールアドレスをユーザー名にはさせない（ログイン・再設定はユーザー名を先に引くので、その人になりすませてしまう）
      sql"""select exists(select 1 from users where lower(username) = lower(${n.username})
              or lower(email) = lower(${n.username}) or lower(verified_email) = lower(${n.username}))""".query[
        Boolean
      ].unique.flatMap {
        case true => fail(AppError(ErrorCode.UsernameTaken, s"ユーザー名「${n.username}」は使われています"))
        case false =>
          sql"""insert into users (id, username, email, email_verified, verified_email, name, given_name, family_name, password_hash, password_changed_at,
                  must_change_password, is_admin, is_service, attributes, source, external_id, picture_url)
                values ($id, ${n.username}, ${n.email}, ${n.emailVerified}, $verified, ${n.name}, ${n.givenName}, ${n.familyName}, ${n.passwordHash},
                  ${n.passwordHash.map(_ =>
              now
            )}, ${n.mustChangePassword}, ${n.isAdmin}, ${n.isService}, ${n.attributes}, ${n.source},
                  ${n.externalId}, ${n.pictureUrl})""".update.run *>
            n.passwordHash.traverse_(h =>
              sql"insert into password_history (user_id, hash) values ($id, $h)".update.run
            ) *>
            releaseVerifiedEmail(id, verified) *>
            findC(id).map(_.toRight(AppError(ErrorCode.UserNotFound)))
      }
    )
  }

  /** プロフィール・権限など、パスワード以外の項目を保存する. */
  def save(user: User): IO[Either[AppError, User]] = {
    // 確認済みの値は、email・emailVerified と食い違わないように必ず整えてから保存する
    val u = user.normalizedEmail
    tx(
      // ユーザー名を変えるときは、ほかの人のメールアドレスも使わせない（create と同じ. 変えないなら確かめない）
      sql"""select exists(select 1 from users o where o.id <> ${u.id} and (lower(o.username) = lower(${u.username})
              or ((lower(o.email) = lower(${u.username}) or lower(o.verified_email) = lower(${u.username}))
                  and not exists(select 1 from users me where me.id = ${u.id} and lower(me.username) = lower(${u.username})))))"""
        .query[Boolean].unique.flatMap {
          case true => fail(AppError(ErrorCode.UsernameTaken, s"ユーザー名「${u.username}」は使われています"))
          case false =>
            findC(u.id).flatMap(before =>
              sql"""update users set username = ${u.username}, email = ${u.email}, email_verified = ${u.emailVerified},
                verified_email = ${u.verifiedEmail}, name = ${u.name},
                given_name = ${u.givenName}, family_name = ${u.familyName}, must_change_password = ${u.mustChangePassword},
                is_admin = ${u.isAdmin}, disabled = ${u.disabled}, attributes = ${u.attributes}, picture_url = ${u.pictureUrl},
                source = ${u.source}, external_id = ${u.externalId}, locale = ${u.locale}, zoneinfo = ${u.zoneinfo},
                phone_number = ${u.phoneNumber}, updated_at = now()
              where id = ${u.id}""".update.run *>
                releaseVerifiedEmail(u.id, u.verifiedEmail.filter(_ => u.emailVerified)).flatMap(released =>
                  // アプリに渡す値が変わったら、使っているアプリへ知らせる（確認済みのアドレスを外された人にも）
                  UserUpdateStore.enqueue(
                    Option.when(before.forall(b => UserStore.visible(b) != UserStore.visible(u)))(u.id).toList ++
                      released
                  )
                ) *>
                findC(u.id).map(_.toRight(AppError(ErrorCode.UserNotFound)))
            )
        }
    )
  }

  /**
   * あるユーザーがアドレスを確認済みにしたら、そのアドレスを「以前の確認済みの値」として持っているだけの
   * ほかのユーザー（別のアドレスに変えて確認待ちの人）からは外す. 手放したアドレスを名乗り続けさせない.
   */
  private def releaseVerifiedEmail(owner: UUID, verified: Option[String]): ConnectionIO[List[UUID]] =
    verified.fold(List.empty[UUID].pure[ConnectionIO])(e =>
      sql"""update users set verified_email = null, updated_at = now()
            where id <> $owner and not email_verified and lower(verified_email) = lower($e) returning id"""
        .query[UUID].to[List]
    )

  /** 消す. 使っていたアプリへの知らせ（user-revoked）を、消す前に sub を控えて積む（同じ取引の中で）. */
  def delete(id: UUID): IO[Boolean] =
    tx(UserUpdateStore.enqueue(List(id)) *> sql"delete from users where id = $id".update.run.map(_ > 0))

  // ------------------------------------------------------------------ パスワード

  /** パスワードを変える（履歴に残し、keep 件より古い履歴は消す）. */
  def setPassword(id: UUID, hash: Option[String], mustChange: Boolean, keep: Int): IO[Unit] = tx(
    sql"""update users set password_hash = $hash, password_changed_at = now(), must_change_password = $mustChange,
            failed_attempts = 0, locked_until = null, updated_at = now() where id = $id""".update.run *>
      hash.traverse_(h => sql"insert into password_history (user_id, hash) values ($id, $h)".update.run) *>
      sql"""delete from password_history where user_id = $id and ctid not in
            (select ctid from password_history where user_id = $id order by created_at desc limit ${math.max(
          keep,
          1
        )})""".update.run.void
  )

  /**
   * 同じパスワードのハッシュを新しい形式に置き換える（bcrypt → Argon2id など）. 変更の日時・失敗の回数は変えない.
   * 今の値が from のままのときだけ書き換え（並行してパスワードが変わっていたら何もしない）、履歴の同じ値も置き換える. 置き換えたら true.
   */
  def rehashPassword(id: UUID, from: String, to: String): IO[Boolean] = tx(
    sql"update users set password_hash = $to where id = $id and password_hash = $from".update.run.flatMap {
      case 0 => false.pure[ConnectionIO]
      case _ =>
        sql"update password_history set hash = $to where user_id = $id and hash = $from".update.run.as(true)
    }
  )

  def passwordHistory(id: UUID, n: Int): IO[List[String]] =
    tx(sql"select hash from password_history where user_id = $id order by created_at desc limit $n".query[
      String
    ].to[List])

  // ------------------------------------------------------------------ ロック

  /** 失敗を数える. max 回に達したら until までロックする（until が None なら管理者が解除するまで = 遠い未来）. 新しい失敗回数とロックの期限. */
  def recordFailure(id: UUID, max: Int, until: Instant): IO[(Int, Option[Instant])] = tx(
    sql"""update users set failed_attempts = failed_attempts + 1,
            locked_until = case when $max > 0 and failed_attempts + 1 >= $max then $until else locked_until end
          where id = $id returning failed_attempts, locked_until""".query[(Int, Option[Instant])].unique
  )

  def unlock(id: UUID): IO[Unit] = tx(
    sql"update users set failed_attempts = 0, locked_until = null, updated_at = now() where id = $id".update.run.void
  )

  def touchLogin(id: UUID): IO[Unit] =
    tx(sql"update users set last_login_at = now(), failed_attempts = 0 where id = $id".update.run.void)

  // ------------------------------------------------------------------ アイコン

  def avatar(id: UUID): IO[Option[(Array[Byte], String)]] =
    tx(sql"select avatar, avatar_type from users where id = $id and avatar is not null".query[(
      Array[Byte],
      String
    )].option)

  def setAvatar(id: UUID, data: Option[(Array[Byte], String)]): IO[Unit] = tx(
    sql"""update users set avatar = ${data.map(_._1)}, avatar_type = ${data.map(_._2)},
            avatar_updated_at = ${data.map(_ => Instant.now())}, updated_at = now() where id = $id""".update.run *>
      UserUpdateStore.enqueue(List(id)).void
  )

  // ------------------------------------------------------------------ 属性の定義

  def attributeDefs: IO[List[AttributeDef]] =
    tx(sql"select key, label, kind, description, user_editable, required, scim_path, sort from attribute_defs order by sort, key".query[
      AttributeDef
    ].to[List])

  def putAttributeDef(d: AttributeDef): IO[Unit] = tx(
    sql"""insert into attribute_defs (key, label, kind, description, user_editable, required, scim_path, sort)
          values (${d.key}, ${d.label}, ${d.kind}, ${d.description}, ${d.userEditable}, ${d.required}, ${d.scimPath}, ${d.sort})
          on conflict (key) do update set label = excluded.label, kind = excluded.kind, description = excluded.description,
            user_editable = excluded.user_editable, required = excluded.required, scim_path = excluded.scim_path, sort = excluded.sort""".update.run.void
  )

  def deleteAttributeDef(key: String): IO[Boolean] =
    tx(sql"delete from attribute_defs where key = $key".update.run.map(_ > 0))
}

object UserStore {

  /** アプリに渡しうる値（クレーム・属性の対応の式が読む値）. 変わったら、使っているアプリへ知らせる. */
  def visible(u: User): Product =
    (
      u.username,
      // メールアドレスは確認済みの値だけを渡す（未確認のアドレスに変えただけでは、渡す値は変わらない）
      u.verifiedEmail,
      u.name,
      u.givenName,
      u.familyName,
      u.attributes,
      u.pictureUrl,
      u.locale,
      u.zoneinfo,
      u.phoneNumber,
      u.disabled
    )
}
