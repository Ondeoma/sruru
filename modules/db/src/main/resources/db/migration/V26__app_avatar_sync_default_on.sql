-- アイコンの連携を既定で有効にする（sruru のアイコンを各サービスで優先する）. 今あるアプリも有効にする.
-- 連携しないサービスは、アプリの設定で外す
alter table applications alter column avatar_sync set default true;
update applications set avatar_sync = true where not avatar_sync;
