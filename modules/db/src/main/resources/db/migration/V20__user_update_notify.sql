-- 利用者の情報（メールアドレス・名前・属性など）が変わったことを、使っているアプリへ知らせる.
-- 知らせる先（任意. 無ければ知らせない）
alter table oidc_clients add column user_update_uri text;

-- アプリを使ったときのホスト名（知らせの iss に使う. アプリが知っている issuer. 既定のホスト名は空）
alter table app_usage add column domain text not null default '';

-- 知らせの送信待ち. アプリ・利用者ごとに1行（送る時に最新の値を作るので、続けて変わっても1回にまとまる）.
-- 送れたら消す. 失敗したら間を空けて送り直す. 新しく変わったら、回数を戻してすぐ送る
create table user_update_outbox (
  app_id     uuid not null references applications(id) on delete cascade,
  user_id    uuid not null references users(id) on delete cascade,
  attempts   int not null default 0,
  next_at    timestamptz not null default now(),
  error      text,
  created_at timestamptz not null default now(),
  primary key (app_id, user_id)
);
create index user_update_outbox_due on user_update_outbox (next_at);
