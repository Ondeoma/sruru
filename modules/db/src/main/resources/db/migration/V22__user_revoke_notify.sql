-- 使えなくなった利用者（無効化・アクセスの取り消し・同意の取り消し・削除）も、使っていたアプリへ知らせる.
-- 削除のあとでも送れるように、積むときにアプリごとの sub と、使ったホスト名を控える.
-- 利用者を消しても送信待ちは残す（利用者への外部キーを外す. アプリを消したときは今までどおり一緒に消す）
alter table user_update_outbox drop constraint if exists user_update_outbox_user_id_fkey;
alter table user_update_outbox add column sub text;
alter table user_update_outbox add column domain text not null default '';
