-- アプリのアイコンの連携. 有効なら、そのサービスで利用者が上げたアイコンを sruru のアイコンとして受け取り、
-- サービスは自分で保存したアイコンを使わずに sruru のアイコン（OIDC の picture）を出す
alter table applications add column avatar_sync boolean not null default false;
