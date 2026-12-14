package sruru.api

import cats.effect.*
import cats.syntax.all.*
import org.http4s.*
import sruru.db.DbSuite

/** 管理 API の Routes を対象ごとに分けた後も、どのパスも受け付けること（ログインなしなら 404 ではなく 401）. */
class AdminRoutesSpec extends DbSuite {

  private val cfg = ApiConfig(publicUrl = "http://localhost:9100", cookieSecure = false)

  /** 分ける前の AdminRoutes のパスの一覧と、その後に足したもの（UUID・キーは見本の値）. */
  private val paths = List(
    "GET /api/admin/dashboard",
    "GET /api/admin/idp-info",
    "GET /api/admin/users",
    "POST /api/admin/users",
    "POST /api/admin/users/import",
    "GET /api/admin/users/00000000-0000-0000-0000-000000000001",
    "PUT /api/admin/users/00000000-0000-0000-0000-000000000001",
    "DELETE /api/admin/users/00000000-0000-0000-0000-000000000001",
    "POST /api/admin/users/00000000-0000-0000-0000-000000000001/password",
    "POST /api/admin/users/00000000-0000-0000-0000-000000000001/unlock",
    "POST /api/admin/users/00000000-0000-0000-0000-000000000001/reset-mfa",
    "POST /api/admin/users/00000000-0000-0000-0000-000000000001/logout",
    "DELETE /api/admin/users/00000000-0000-0000-0000-000000000001/sessions/00000000-0000-0000-0000-000000000001",
    "DELETE /api/admin/users/00000000-0000-0000-0000-000000000001/consents/00000000-0000-0000-0000-000000000001",
    "POST /api/admin/users/00000000-0000-0000-0000-000000000001/avatar",
    "DELETE /api/admin/users/00000000-0000-0000-0000-000000000001/avatar",
    "POST /api/admin/users/00000000-0000-0000-0000-000000000001/certs",
    "DELETE /api/admin/users/00000000-0000-0000-0000-000000000001/certs/00000000-0000-0000-0000-000000000001",
    "POST /api/admin/users/00000000-0000-0000-0000-000000000001/tokens",
    "GET /api/admin/groups",
    "POST /api/admin/groups",
    "GET /api/admin/groups/00000000-0000-0000-0000-000000000001",
    "PUT /api/admin/groups/00000000-0000-0000-0000-000000000001",
    "DELETE /api/admin/groups/00000000-0000-0000-0000-000000000001",
    "GET /api/admin/groups/00000000-0000-0000-0000-000000000001/members",
    "GET /api/admin/groups/00000000-0000-0000-0000-000000000001/policy-editors",
    "PUT /api/admin/groups/00000000-0000-0000-0000-000000000001/policy-editors",
    "PUT /api/admin/groups/00000000-0000-0000-0000-000000000001/members",
    "POST /api/admin/groups/00000000-0000-0000-0000-000000000001/members",
    "DELETE /api/admin/groups/00000000-0000-0000-0000-000000000001/members/00000000-0000-0000-0000-000000000001",
    "GET /api/admin/attributes",
    "PUT /api/admin/attributes/k1",
    "DELETE /api/admin/attributes/k1",
    "GET /api/admin/apps",
    "POST /api/admin/apps",
    "GET /api/admin/apps/00000000-0000-0000-0000-000000000001",
    "PUT /api/admin/apps/00000000-0000-0000-0000-000000000001",
    "DELETE /api/admin/apps/00000000-0000-0000-0000-000000000001",
    "GET /api/admin/apps/00000000-0000-0000-0000-000000000001/group-names",
    "PUT /api/admin/apps/00000000-0000-0000-0000-000000000001/group-names",
    "GET /api/admin/apps/00000000-0000-0000-0000-000000000001/domain-overrides",
    "PUT /api/admin/apps/00000000-0000-0000-0000-000000000001/domain-overrides",
    "POST /api/admin/apps/00000000-0000-0000-0000-000000000001/secret",
    "POST /api/admin/apps/00000000-0000-0000-0000-000000000001/icon",
    "POST /api/admin/apps/00000000-0000-0000-0000-000000000001/icon/fetch",
    "DELETE /api/admin/apps/00000000-0000-0000-0000-000000000001/icon",
    "POST /api/admin/apps/00000000-0000-0000-0000-000000000001/preview",
    "GET /api/admin/apps/00000000-0000-0000-0000-000000000001/notify",
    "POST /api/admin/apps/00000000-0000-0000-0000-000000000001/notify/resume",
    "POST /api/admin/saml/parse-metadata",
    "POST /api/admin/expr/test",
    "GET /api/admin/policies",
    "PUT /api/admin/policies",
    "POST /api/admin/logos",
    "GET /api/admin/federation",
    "POST /api/admin/federation",
    "PUT /api/admin/federation/00000000-0000-0000-0000-000000000001",
    "DELETE /api/admin/federation/00000000-0000-0000-0000-000000000001",
    "POST /api/admin/federation/00000000-0000-0000-0000-000000000001/sync",
    "GET /api/admin/cert-authorities",
    "POST /api/admin/cert-authorities",
    "DELETE /api/admin/cert-authorities/00000000-0000-0000-0000-000000000001",
    "GET /api/admin/tokens",
    "DELETE /api/admin/tokens/00000000-0000-0000-0000-000000000001",
    "GET /api/admin/keys",
    "POST /api/admin/keys/rotate",
    "DELETE /api/admin/keys/k1",
    "GET /api/admin/audit",
    "GET /api/admin/audit.csv",
    "POST /api/admin/audit/verify"
  )

  withDb("管理 API のすべてのパスが、ログインなしでは 401 になる") { xa =>
    new TestStack(xa, cfg).services().flatMap { v =>
      val app = v.admin.routes.orNotFound
      paths.traverse { line =>
        val Array(m, p) = line.split(' ')
        app.run(Request[IO](Method.fromString(m).toOption.get, Uri.unsafeFromString(p))).map(r => line -> r.status.code)
      }.map { rs =>
        assertEquals(rs.size, 70)
        assertEquals(rs.filter(_._2 != 401), Nil)
      }
    }
  }
}
