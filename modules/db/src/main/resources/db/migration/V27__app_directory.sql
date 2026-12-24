-- アプリごとに、サービスから利用者・グループの名前を探せるか（/api/directory/users・groups）を切り替える.
-- 今あるアプリの動きを変えないよう、既定は探せる. 探させないアプリは、アプリの設定で外す
alter table applications add column directory_users boolean not null default true;
alter table applications add column directory_groups boolean not null default true;
