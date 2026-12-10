package sruru.security

import java.nio.charset.StandardCharsets

/**
 * WebAuthn で使う範囲の CBOR（RFC 8949）の読み取り. 長さを先に書く形だけを受け付ける（長さ不定の形・浮動小数は断る）.
 * 値は Long（整数）・Array[Byte]・String・List[Any]・Map[Any, Any]・Boolean・null（None）になる.
 */
object Cbor {
  private val MaxDepth = 16

  final class CborError(msg: String) extends Exception(msg)

  /** 先頭の1つの値と、読み終えた位置. */
  def decodeFirst(b: Array[Byte], from: Int = 0): Either[String, (Any, Int)] =
    try Right(read(b, from, 0))
    catch {
      case e: CborError => Left(e.getMessage)
      case _: ArrayIndexOutOfBoundsException => Left("CBOR が途中で終わっています")
    }

  /** 全体で1つの値（後ろに余りがあれば断る）. */
  def decode(b: Array[Byte]): Either[String, Any] =
    decodeFirst(b).flatMap((v, end) => Either.cond(end == b.length, v, "CBOR の後ろに余分なデータがあります"))

  private def fail(msg: String) = throw new CborError(msg)

  private def argument(b: Array[Byte], pos: Int, info: Int): (Long, Int) =
    info match {
      case n if n < 24 => (n.toLong, pos)
      case 24 => (b(pos) & 0xffL, pos + 1)
      case 25 => (((b(pos) & 0xffL) << 8) | (b(pos + 1) & 0xffL), pos + 2)
      case 26 => ((0 until 4).foldLeft(0L)((a, i) => (a << 8) | (b(pos + i) & 0xffL)), pos + 4)
      case 27 =>
        val v = (0 until 8).foldLeft(0L)((a, i) => (a << 8) | (b(pos + i) & 0xffL))
        if v < 0 then fail("CBOR の値が大きすぎます") else (v, pos + 8)
      case _ => fail("長さ不定の CBOR には対応していません")
    }

  private def length(n: Long, b: Array[Byte], pos: Int): Int =
    if n > b.length - pos then fail("CBOR が途中で終わっています") else n.toInt

  private def read(b: Array[Byte], pos: Int, depth: Int): (Any, Int) = {
    if depth > MaxDepth then fail("CBOR の入れ子が深すぎます")
    val head = b(pos) & 0xff
    val major = head >> 5
    val info = head & 0x1f
    major match {
      case 7 =>
        info match {
          case 20 => (false, pos + 1)
          case 21 => (true, pos + 1)
          case 22 | 23 => (None, pos + 1)
          case _ => fail("この CBOR の値には対応していません")
        }
      case _ =>
        val (n, p) = argument(b, pos + 1, info)
        major match {
          case 0 => (n, p)
          case 1 => (-1L - n, p)
          case 2 =>
            val len = length(n, b, p)
            (b.slice(p, p + len), p + len)
          case 3 =>
            val len = length(n, b, p)
            (new String(b, p, len, StandardCharsets.UTF_8), p + len)
          case 4 =>
            val count = length(n, b, p)
            val (items, end) = (0 until count).foldLeft((List.empty[Any], p)) {
              case ((acc, at), _) =>
                val (v, next) = read(b, at, depth + 1)
                (v :: acc, next)
            }
            (items.reverse, end)
          case 5 =>
            val count = length(n, b, p)
            val (m, end) = (0 until count).foldLeft((Map.empty[Any, Any], p)) {
              case ((acc, at), _) =>
                val (k, afterKey) = read(b, at, depth + 1)
                val (v, next) = read(b, afterKey, depth + 1)
                if acc.contains(k) then fail("CBOR の map のキーが重複しています")
                (acc.updated(k, v), next)
            }
            (m, end)
          case 6 => read(b, p, depth + 1) // タグは中身だけ使う
          case _ => fail("CBOR の形が正しくありません")
        }
    }
  }
}
