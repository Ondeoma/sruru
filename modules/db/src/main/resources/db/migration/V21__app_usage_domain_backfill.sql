-- 既存の利用の記録に、アプリを使ったホスト名を埋める（V20 で足した列. 利用者の情報の変更の知らせの iss に使う）.
-- これまでに出したトークン（リフレッシュトークン・アクセストークン）のうち、期限がいちばん遅い（最近出した）もののホスト名を使う.
-- トークンが残っていない分は空（既定のホスト名）のまま. 次にアプリへログインしたときに入る
update app_usage u set domain = t.domain
from (
  select distinct on (user_id, app_id) user_id, app_id, domain from (
    select user_id, app_id, domain, expires_at from refresh_tokens
    union all
    select user_id, app_id, domain, expires_at from access_tokens where app_id is not null and user_id is not null
  ) x
  order by user_id, app_id, expires_at desc
) t
where t.user_id = u.user_id and t.app_id = u.app_id and u.domain = '';
