-- 落ちているアプリへの知らせ（利用者の情報の変更）を一時的に止める.
-- アプリごとに、続けて失敗した回数と、止める期限を持つ. 送れたら回数を 0 に戻し、止めるのをやめる.
-- 行が無いアプリは、止めていない（前の版はこの表を見ずに送り続ける. 同時に動いても壊れない）
create table app_notify_health (
  app_id          uuid primary key references applications(id) on delete cascade,
  failures        int not null default 0,
  paused_until    timestamptz,
  last_error      text,
  last_failure_at timestamptz,
  updated_at      timestamptz not null default now()
);
