package sruru.core

/**
 * MCP のリソースの URL（RFC 8707 の resource. アクセストークンの aud にする）.
 * 比べるときは normalize した値どうしで比べる（末尾の / の有無だけを同じとみなす. ホスト名の大小は小文字にそろえる）.
 */
object McpResource {

  /** 登録・照合に使う形（スキームとホストを小文字に、末尾の / を除く）. 読めなければ None. */
  def normalize(s: String): Option[String] =
    scala.util.Try(new java.net.URI(s.trim)).toOption.filter(valid).map { u =>
      val port = if u.getPort == -1 then "" else s":${u.getPort}"
      val path = Option(u.getRawPath).getOrElse("").stripSuffix("/")
      s"${u.getScheme.toLowerCase}://${u.getHost.toLowerCase}$port$path"
    }

  /** https の URL（手元の開発だけ http の localhost も許す）. クエリ・フラグメント・利用者の情報は付けない（RFC 8707 2）. */
  private def valid(u: java.net.URI): Boolean = {
    val scheme = Option(u.getScheme).map(_.toLowerCase)
    val host = Option(u.getHost).filter(_.nonEmpty)
    host.isDefined && u.getRawQuery == null && u.getRawFragment == null && u.getRawUserInfo == null &&
    (scheme.contains("https") || scheme.contains("http") && host.exists(sbirds.shared.LocalHost.is))
  }
}

/**
 * MCP のリソース（各サービスの /mcp）へのスコープ. `<アプリのスラッグ>:read`・`<アプリのスラッグ>:write`.
 * クライアントの設定のスコープに Marker（mcp）があるクライアントだけが、resource を指定してこれを求められる.
 */
object McpScopes {
  val Marker = "mcp"
  val Kinds = List("read", "write")

  def of(slug: String): List[String] = Kinds.map(k => s"$slug:$k")

  /** MCP のスコープか（「スラッグ:read」「スラッグ:write」）. */
  def is(s: String): Boolean = Kinds.exists(k => s.endsWith(s":$k") && s.length > k.length + 1)

  /** スコープの並びに含まれる MCP のリソースのスラッグ（1 つの許可は 1 つのリソースだけ）. */
  def slugOf(scopes: List[String]): Option[String] =
    scopes.filter(is).map(s => s.take(s.lastIndexOf(':'))).distinct match {
      case List(one) => Some(one)
      case _ => None
    }
}
