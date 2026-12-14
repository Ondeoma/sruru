package sruru.api

import cats.syntax.all.*
import io.circe.Json
import sruru.core.*
import sruru.shared.UserReq
import sbirds.shared.Csv

/**
 * CSV でのユーザーの一括登録の、行の読み取り. 1 行目は見出し（列の順は自由. 日本語・英語のどちらでもよい）.
 * 列: ユーザー名（必須）・名前・メールアドレス・名・姓・電話番号・ロケール・タイムゾーン・グループ（; 区切り. 名前か ID）・
 * パスワード（空なら生成）. カスタム属性は、キー・表示名・「attr:キー」の見出しで書く. 分からない見出しは誤りにする（書き間違いを黙って捨てない）.
 */
object UserImport {

  val MaxRows = 1000

  /** 読み取った行. error があれば、その行は登録しない. */
  final case class Row(line: Int,
                       req: UserReq,
                       groups: List[String],
                       password: Option[String],
                       error: Option[String])

  private enum Col {
    case Username, Name, Email, Given, Family, Phone, Locale, Zone, Groups, Password
    case Attr(d: AttributeDef)
  }

  private val Filler = "[\\s　_\\-]+".r

  private def norm(s: String): String = Filler.replaceAllIn(s.trim.toLowerCase, "")

  private val fixed: Map[String, Col] = List(
    Col.Username -> List("username", "user", "login", "ユーザー名", "ユーザーid", "ログインid"),
    Col.Name -> List("name", "displayname", "名前", "氏名", "表示名"),
    Col.Email -> List("email", "mail", "emailaddress", "メールアドレス", "メール"),
    Col.Given -> List("givenname", "firstname", "名"),
    Col.Family -> List("familyname", "lastname", "姓"),
    Col.Phone -> List("phone", "phonenumber", "tel", "電話番号", "電話"),
    Col.Locale -> List("locale", "ロケール", "言語"),
    Col.Zone -> List("zoneinfo", "timezone", "タイムゾーン"),
    Col.Groups -> List("groups", "group", "グループ", "所属グループ"),
    Col.Password -> List("password", "パスワード", "初期パスワード")
  ).flatMap((c, names) => names.map(n => norm(n) -> c)).toMap

  private def column(h: String, defs: List[AttributeDef]): Either[String, Col] = {
    val n = norm(h)
    val attr = n.stripPrefix("attr:").stripPrefix("属性:")
    fixed.get(n)
      .orElse(defs.find(d => norm(d.key) == attr || norm(d.label) == attr).map(Col.Attr(_)))
      .toRight(s"見出し「${h.trim}」が分かりません")
  }

  /** 属性の値（空なら設定しない）. 種類に合わせて JSON にする（妥当かは登録のときに Attrs.validate で確かめる）. */
  private def attrValue(d: AttributeDef, v: String): Either[String, Json] =
    d.kind match {
      case "number" => v.toDoubleOption.flatMap(Json.fromDouble).toRight(s"「${d.label}」は数で書いてください")
      case "boolean" =>
        norm(v) match {
          case "true" | "1" | "yes" | "はい" | "○" | "有" => Right(Json.True)
          case "false" | "0" | "no" | "いいえ" | "×" | "無" => Right(Json.False)
          case _ => Left(s"「${d.label}」は true か false で書いてください")
        }
      case "list" => Right(Json.fromValues(split(v).map(Json.fromString)))
      case _ => Right(Json.fromString(v))
    }

  /** グループ・リストの区切り（; ； | 、）. */
  def split(v: String): List[String] = v.split("[;；|、]").toList.map(_.trim).filter(_.nonEmpty)

  /** CSV を行にする. 見出しが読めなければ Left. */
  def parse(text: String, defs: List[AttributeDef]): Either[String, List[Row]] =
    Csv.parseNumbered(text).filter((_, r) => Csv.nonBlank(r)) match {
      case Nil => Left("CSV が空です")
      case (_, header) :: body =>
        header.traverse(column(_, defs)).flatMap { cols =>
          val dup = cols.groupBy(identity).collect { case (c, xs) if xs.size > 1 => c }
          if !cols.contains(Col.Username) then Left("見出しに「ユーザー名」（username）の列がありません")
          else if dup.nonEmpty then Left("同じ列が2つあります")
          else if body.isEmpty then Left("登録する行がありません")
          else if body.size > MaxRows then Left(s"一度に登録できるのは $MaxRows 行までです")
          else Right(body.map((line, cells) => row(line, cols.zip(cells.map(_.trim) ++ List.fill(cols.size)("")))))
        }
    }

  private def row(line: Int, cells: List[(Col, String)]): Row = {
    def get(c: Col): Option[String] = cells.collectFirst { case (`c`, v) if v.nonEmpty => v }
    val attrs = cells.collect { case (Col.Attr(d), v) if v.nonEmpty => attrValue(d, v).map(d.key -> _) }.sequence
    val req = UserReq(
      username = get(Col.Username).getOrElse(""),
      name = get(Col.Name).getOrElse(""),
      email = get(Col.Email),
      givenName = get(Col.Given),
      familyName = get(Col.Family),
      attributes = attrs.fold(_ => Json.obj(), Json.fromFields),
      locale = get(Col.Locale),
      zoneinfo = get(Col.Zone),
      phoneNumber = get(Col.Phone)
    )
    Row(line, req, get(Col.Groups).toList.flatMap(split), get(Col.Password), attrs.left.toOption)
  }
}
