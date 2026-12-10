#!/usr/bin/env bash
# 複数台の構成（scripts/ha-up.sh）の試験: ノードや DB のプライマリを止めながら、ユーザーの作成・読み出しが続けられるか（流れは lib.sh の ha_check）
# sruru に固有の確かめ（ha_extra）: ログインしたセッションがどのノードでも使える（セッションは DB）・OIDC の署名鍵（JWKS）が全ノードで共通
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh
PASSWORD=Ha-Test-Pass-2026x
TAG=ha$(date +%H%M%S)
# sruru には開発用のログインがないので、最初の管理者を作り（起動時のログのトークン. 作成済みなら飛ばす）、パスワードでログインする
ha_login() {
  HA_COOKIE=$(mktemp)
  local token flow
  token=$($HA_DC logs $(ha_nodes) 2>/dev/null | grep -o 'セットアップのトークン: [^ ]*' | head -1 | awk '{print $2}' || true)
  [ -n "$token" ] && { ha_api POST /api/setup "{\"token\":\"$token\",\"username\":\"admin\",\"name\":\"管理者\",\"email\":\"admin@example.com\",\"password\":\"$PASSWORD\"}" >/dev/null || true; }
  flow=$(curl -sf -c "$HA_COOKIE" -b "$HA_COOKIE" -H 'Content-Type: application/json' -H 'X-Sruru: 1' -X POST -d '{}' "$HA_BASE/api/login/start" | ha_json "d['id']")
  [ "$(curl -sf -c "$HA_COOKIE" -b "$HA_COOKIE" -H 'Content-Type: application/json' -H 'X-Sruru: 1' -X POST \
    -d "{\"flowId\":\"$flow\",\"username\":\"admin\",\"password\":\"$PASSWORD\"}" "$HA_BASE/api/login/password" | ha_json "d['stage']")" = done ]
}
# ユーザー名に使えない文字があるので、題名からユーザー名を決める（同じ題名なら同じユーザー名）
ha_create() { ha_api POST /api/admin/users "{\"username\":\"$TAG-$(echo "$1" | cksum | cut -d' ' -f1)\",\"name\":\"$1\"}" | ha_json "d['id']"; }
ha_read() { ha_api GET "/api/admin/users/$1"; }
ha_count() { ha_api GET "/api/admin/users?q=$TAG" | ha_json "d['total']"; }
ha_extra() {
  for _ in 1 2 3 4 5 6; do ha_api GET /api/me >/dev/null; done
  echo "OK: 6 回とも同じセッションで読めた（どのノードでも使える）"
  local kids
  kids=$(for _ in 1 2 3 4 5 6; do curl -sf "$HA_BASE/oauth2/jwks" | ha_json "' '.join(sorted(k['kid'] for k in d['keys']))"; done | sort -u)
  [ -n "$kids" ] && [ "$(echo "$kids" | wc -l | tr -d ' ')" = 1 ]
  echo "OK: JWKS の鍵 $(echo $kids | wc -w | tr -d ' ') 個（6 回とも同じ. 全ノードで共通）"
}
ha_check
