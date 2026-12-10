package sruru.core

/** CSV の読み書き（RFC 4180. "..." の中の改行・"" に対応. 先頭の BOM は捨て、空の行は飛ばす）. 各行は（行番号〈1 始まり〉, セル）. */
object Csv {

  def parse(text: String): List[(Int, List[String])] = {
    val s = text.stripPrefix("\uFEFF")
    val rows = List.newBuilder[(Int, List[String])]
    var row = List.newBuilder[String]
    val cell = new StringBuilder
    var inQ = false
    var line = 1
    var start = 1
    def endCell(): Unit = { row += cell.toString; cell.clear() }
    def endRow(): Unit = {
      endCell()
      val r = row.result()
      if r.exists(_.trim.nonEmpty) then rows += (start -> r)
      row = List.newBuilder[String]
    }
    var i = 0
    while (i < s.length) {
      val c = s.charAt(i)
      if inQ then {
        if c == '"' then {
          if i + 1 < s.length && s.charAt(i + 1) == '"' then { cell.append('"'); i += 1 }
          else inQ = false
        } else {
          if c == '\n' then line += 1
          cell.append(c)
        }
      } else
        c match {
          case '"' => inQ = true
          case ',' => endCell()
          case '\r' => ()
          case '\n' =>
            endRow(); line += 1; start = line
          case _ => cell.append(c)
        }
      i += 1
    }
    endRow()
    rows.result()
  }

  /**
   * 書き出すセル（"..." で囲む）. 式として動く文字（= + - @）で始まる値は、表計算ソフトで実行されないよう先頭に ' を付ける
   * （先頭の空白・タブ・改行の後に式が続く形も含む）.
   */
  def cell(v: String): String = {
    val t =
      if v.dropWhile(_.isWhitespace).headOption.exists("=+-@".contains(_)) || v.headOption.exists("\t\r\n".contains(_))
      then "'" + v
      else v
    "\"" + t.replace("\"", "\"\"") + "\""
  }
}
