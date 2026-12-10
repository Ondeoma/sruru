-- 上流の IdP が確認済み（email_verified）としないメールアドレスも、確認済みとして扱う（管理者が信頼する IdP だけで有効にする）
alter table federation_providers add column trust_email boolean not null default false;
