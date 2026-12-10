-- 利用者がどのアプリを使ったか（アプリへのログイン = 認可のたびに last_at を更新する）.
-- アプリから「解約した」と知らせを受けたとき、ほかのアプリを使っているかの判断に使う（同意は省略されることがあるので代わりにならない）.
create table app_usage (
  user_id  uuid not null references users(id) on delete cascade,
  app_id   uuid not null references applications(id) on delete cascade,
  first_at timestamptz not null default now(),
  last_at  timestamptz not null default now(),
  primary key (user_id, app_id)
);
create index app_usage_app on app_usage (app_id);

-- 既存の分: 監査ログのアプリへのログイン・同意・リフレッシュトークン・連携（デバイスなど）から埋める
insert into app_usage (user_id, app_id, first_at, last_at)
select user_id, app_id, min(at), max(at) from (
  select a.actor_id as user_id, ap.id as app_id, a.at
    from audit_log a join applications ap on ap.id::text = a.target_id
    where a.action in ('app.authorize', 'device.approve') and a.success and a.target_type = 'application' and a.actor_id is not null
  union all select user_id, app_id, created_at from consents
  union all select user_id, app_id, created_at from refresh_tokens
  union all select g.user_id, c.app_id, g.created_at from oauth_grants g join oidc_clients c on c.client_id = g.client_id
) x
where exists (select 1 from users u where u.id = x.user_id)
group by user_id, app_id;
