-- アプリの MCP のリソースの URL（例: https://skea.example.com/mcp）. 書いたアプリは、Claude Code などのクライアントが
-- resource（RFC 8707）で指定して、そのサービスの MCP 用のアクセストークン（aud がこの URL）を受け取れる
alter table applications add column mcp_resource text;
create unique index applications_mcp_resource on applications (mcp_resource) where mcp_resource is not null;
