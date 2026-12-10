package sruru.api

import cats.effect.IO
import cats.syntax.all.*
import io.circe.Json
import sruru.core.*

/**
 * 属性の値を定義に合わせて確かめる.
 * 必須: 定義の「必須」（どこでも）と、ホスト名（ドメイン）のポリシーで必須にした属性（alsoRequired. そのホスト名でだけ）.
 */
object Attrs {

  /** 値の大きさの上限（文字列の長さ・リストの件数）. 値はトークン・監査ログに毎回載るので、際限なく入れさせない. */
  private val MaxText = 2000
  private val MaxItems = 200

  def validate(defs: List[AttributeDef],
               attrs: Json,
               onlyEditable: Boolean,
               previous: Json,
               alsoRequired: Set[String] = Set.empty): Either[String, Json] = {
    val obj = attrs.asObject.getOrElse(io.circe.JsonObject.empty)
    val byKey = defs.map(d => d.key -> d).toMap
    val checked = obj.toList.traverse {
      (k, v) =>
        byKey.get(k) match {
          case None => Left(s"属性「$k」は定義されていません")
          case Some(d) if onlyEditable && !d.userEditable => Left(s"属性「${d.label}」は変更できません")
          case Some(d) =>
            val ok = v.isNull ||
              (d.kind match {
                case "number" => v.isNumber
                case "boolean" => v.isBoolean
                case "list" =>
                  v.asArray.exists(a => a.size <= MaxItems && a.forall(_.asString.exists(_.length <= MaxText)))
                case "date" => v.asString.exists(s => scala.util.Try(java.time.LocalDate.parse(s)).isSuccess)
                case _ => v.asString.exists(_.length <= MaxText)
              })
            Either.cond(ok, k -> v, s"属性「${d.label}」の値の形式が正しくありません")
        }
    }
    checked.flatMap { kvs =>
      // 変更できない属性は前の値を残す
      val merged = if onlyEditable then previous.deepMerge(Json.fromFields(kvs)) else Json.fromFields(kvs)
      // 本人が変えるときは、本人が変更できる必須の属性だけ確かめる（管理者が入れる属性は、本人には埋められない）
      defs.find(d => required(d, alsoRequired) && (!onlyEditable || d.userEditable) && blank(merged, d.key)) match {
        case Some(d) => Left(s"「${d.label}」を入力してください")
        case None => Right(merged.dropNullValues)
      }
    }
  }

  /** このホスト名で必須にした属性（既定のホスト名・要求の外では無し）. */
  def siteRequired: IO[Set[String]] = Site.current.map(_.fold(Set.empty[String])(_.policy.requiredAttributes.toSet))

  /** 本人に入力を求める属性（本人が変更できて、必須のもの）. */
  def requiredEditable(defs: List[AttributeDef], alsoRequired: Set[String]): List[AttributeDef] =
    defs.filter(d => d.userEditable && required(d, alsoRequired))

  /** 本人に入力を求める属性のうち、まだ空のもの（ログインのときに入力を求める）. */
  def missingEditable(defs: List[AttributeDef], attrs: Json, alsoRequired: Set[String]): List[AttributeDef] =
    requiredEditable(defs, alsoRequired).filter(d => blank(attrs, d.key))

  /**
   * 登録のときの表示名. 入力が空なら、本人に入力を求める文字列の属性（並び順の先頭. ニックネームなど）の値で埋める.
   * どちらも無ければ None（呼ぶ側でユーザー名にする）.
   */
  def displayName(entered: String, defs: List[AttributeDef], attrs: Json, alsoRequired: Set[String]): Option[String] = {
    def clean(s: String) = Option(s.trim.take(200)).filter(_.nonEmpty)
    clean(entered).orElse(
      requiredEditable(defs, alsoRequired).filter(_.kind == "string")
        .flatMap(d => attrs.hcursor.get[String](d.key).toOption.flatMap(clean)).headOption
    )
  }

  private def required(d: AttributeDef, alsoRequired: Set[String]): Boolean = d.required || alsoRequired(d.key)

  private def blank(attrs: Json, key: String): Boolean =
    attrs.hcursor.downField(key).focus.forall(j =>
      j.isNull || j.asString.exists(_.trim.isEmpty) || j.asArray.exists(_.isEmpty)
    )
}
