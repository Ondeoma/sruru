-- 本人が選んだ、メールで届くコードでの2段階認証（行があれば有効. 認証アプリを登録しなくても、ログインのときにメールのコードを求める）
create table mfa_email (
  user_id    uuid primary key references users(id) on delete cascade,
  created_at timestamptz not null default now()
);
