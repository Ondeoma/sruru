package sruru.web

import org.scalajs.dom

import scala.scalajs.js

/**
 * 保存の帯（.savebar）と、⌘S・Ctrl+S での保存.
 *
 * 画面ごとに仕掛けを書かずに済むよう、文書全体で入力と送信を見張る.
 *   - 保存の帯を持つフォームに入力すると、フォームに dirty の印を付ける（帯に「未保存の変更があります」と出す. 文言は CSS）.
 *     送ると印を外す.
 *   - ⌘S・Ctrl+S: 入力中の欄のフォームを、なければ画面に見えている保存の帯のフォームを送る. ブラウザの「ページを保存」は出さない.
 *     送るのは、保存の帯（.savebar）か、ダイアログの保存のボタン列（.save-actions）を持つフォームだけ
 *     （メールを送る・ログインするなどのフォームを、うっかり送らないため）.
 */
object SaveBar {

  private def formOf(t: dom.EventTarget): Option[dom.html.Form] = t match {
    case e: dom.Element => Option(e.closest("form")).map(_.asInstanceOf[dom.html.Form])
    case _ => None
  }

  private def hasBar(f: dom.html.Form): Boolean = f.querySelector(".savebar") != null

  private def savable(f: dom.html.Form): Boolean = f.querySelector(".savebar, .save-actions") != null

  /** 送るボタンが押せるフォームか（保存中で押せないときは送らない）. */
  private def submittable(f: dom.html.Form): Boolean = {
    val b = f.querySelectorAll("button[type=submit]")
    (0 until b.length).exists(i => !b(i).asInstanceOf[dom.html.Button].disabled)
  }

  private def visible(e: dom.Element): Boolean = e.getClientRects().length > 0

  def install(): Unit = {
    val root = dom.document.documentElement
    if (dom.window.navigator.userAgent.contains("Mac")) root.setAttribute("data-mac", "")
    val mark: js.Function1[dom.Event, Unit] = e => formOf(e.target).filter(hasBar).foreach(_.classList.add("dirty"))
    dom.document.addEventListener("input", mark, true)
    dom.document.addEventListener("change", mark, true)
    dom.document.addEventListener(
      "submit",
      (e: dom.Event) => formOf(e.target).foreach(_.classList.remove("dirty")),
      true
    )
    dom.document.addEventListener(
      "keydown",
      (e: dom.KeyboardEvent) =>
        if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase == "s") {
          val focused = Option(dom.document.activeElement).flatMap(formOf).filter(f => savable(f) && submittable(f))
          // 開いているダイアログを、画面の保存の帯より先にする
          def all(sel: String) = { val l = dom.document.querySelectorAll(sel); (0 until l.length).map(l(_)) }
          lazy val barForm = (all(".modal .save-actions") ++ all(".savebar")).filter(visible).flatMap(b =>
            formOf(b)
          ).find(submittable)
          focused.orElse(barForm).foreach { f =>
            e.preventDefault()
            f.asInstanceOf[js.Dynamic].requestSubmit()
          }
        }
    )
  }
}
