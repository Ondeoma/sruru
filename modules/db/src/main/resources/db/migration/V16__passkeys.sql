-- パスキー（WebAuthn）. ホスト名（RP ID）ごとに登録する（id.example.com で登録したものは id.example.net では使えない）.
-- public_key は COSE の形のまま. sign_count は署名の回数（複製された認証器を見つけるため）.
create table passkeys (
  id            uuid primary key,
  user_id       uuid not null references users(id) on delete cascade,
  rp_id         text not null,
  credential_id bytea not null,
  public_key    bytea not null,
  alg           integer not null,
  sign_count    bigint not null default 0,
  name          text not null default '',
  backup        boolean not null default false,
  created_at    timestamptz not null default now(),
  last_used_at  timestamptz,
  unique (rp_id, credential_id)
);
create index passkeys_user on passkeys (user_id);

-- 登録のチャレンジ（1回だけ使える. ログインのチャレンジは login_flows.data に持つ）
create table passkey_challenges (
  id         uuid primary key,
  user_id    uuid not null references users(id) on delete cascade,
  rp_id      text not null,
  challenge  bytea not null,
  expires_at timestamptz not null
);
create index passkey_challenges_user on passkey_challenges (user_id);
