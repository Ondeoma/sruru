-- ドメイン（ホスト名）ごとのアプリケーションの基本設定の上書き. null の項目はアプリケーションの値のまま.
-- そのホスト名での表示（ポータル・ログインと同意の画面・ID トークンの sbirds_apps など）と、認可の可否に効く.
create table application_domain_overrides (
  app_id         uuid not null references applications(id) on delete cascade,
  domain_id      uuid not null references domains(id) on delete cascade,
  name           text,
  description    text,
  logo           text,          -- brand_logos の ID
  enabled        boolean,
  show_in_portal boolean,
  primary key (app_id, domain_id)
);
create index application_domain_overrides_domain on application_domain_overrides (domain_id);
