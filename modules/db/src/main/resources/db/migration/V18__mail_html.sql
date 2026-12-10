-- メールの HTML の本文（文字の本文 body と一緒に送る. 古いメールは null で、文字だけで送る）
alter table mail_outbox add column html text;
