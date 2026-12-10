-- 2段階認証を省略するブラウザ. ログインの2段階目で「このブラウザでは省略する」を選ぶと作る.
-- ブラウザの Cookie に生のトークン、ここにはそのハッシュを持つ. 期限（expires_at）は作ったときのポリシーの日数.
-- ポリシーの日数を後で短くしたときは、created_at からの日数でも確かめる（短い方）.
create table mfa_trusted_browsers (
  id           uuid primary key,
  user_id      uuid not null references users(id) on delete cascade,
  token_hash   bytea not null unique,
  user_agent   text,
  created_at   timestamptz not null default now(),
  expires_at   timestamptz not null,
  last_used_at timestamptz
);
create index mfa_trusted_browsers_user on mfa_trusted_browsers (user_id);
