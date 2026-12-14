package sruru.api

import cats.effect.IO
import ch.qos.logback.classic.LoggerContext
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import munit.CatsEffectSuite
import org.http4s.Status
import org.http4s.headers.Location
import org.slf4j.LoggerFactory
import sruru.core.ErrorCode

import scala.jdk.CollectionConverters.*

/** 画面のエラー（/error）: 利用者に見せる文言は今までどおり、ログにはエラーコードを出す. */
class ErrorPageSpec extends CatsEffectSuite {

  /** "app" のロガーに出た行を集めながら f を流す. */
  private def logged[A](f: IO[A]): IO[(A, List[String])] = IO.defer {
    val ctx = LoggerFactory.getILoggerFactory.asInstanceOf[LoggerContext]
    val list = new ListAppender[ILoggingEvent]()
    list.setContext(ctx)
    list.start()
    val logger = ctx.getLogger("app")
    logger.addAppender(list)
    f.map(a => (a, list.list.asScala.map(_.getFormattedMessage).toList)).guarantee(IO(logger.detachAppender(list)).void)
  }

  private def message(r: org.http4s.Response[IO]): Option[String] =
    r.headers.get[Location].flatMap(_.uri.query.params.get("message"))

  test("文言はコードの文言（detail があれば「文言: detail」）. ログにはコードと detail") {
    for {
      (r, lines) <- logged(AuthGate.errorPage(ErrorCode.SamlRequestUnreadable, "XML が壊れています"))
      _ = assertEquals(r.status, Status.SeeOther)
      _ = assertEquals(message(r), Some("SAML の要求を読めません: XML が壊れています"))
      _ = assert(lines.exists(_.startsWith("[SRURU-2056] 400 SAML の要求を読めません: XML が壊れています")), lines.toString)
      (r2, lines2) <- logged(AuthGate.errorPage(ErrorCode.SsoClientUnknown))
      _ = assertEquals(message(r2), Some("アプリケーションが登録されていません（client_id が違います）"))
      _ = assert(lines2.exists(_.startsWith("[SRURU-2042]")), lines2.toString)
    } yield ()
  }

  test("文言を指定したとき（値が文の途中に入る）は、その文言を見せ、ログにはコードと detail") {
    for {
      (r, lines) <- logged(AuthGate.errorPageAs(
        ErrorCode.SamlServiceUnknown,
        "SAML のサービス（https://sp.example.com）が登録されていません",
        "https://sp.example.com"
      ))
      _ = assertEquals(message(r), Some("SAML のサービス（https://sp.example.com）が登録されていません"))
      _ = assert(
        lines.exists(_.startsWith("[SRURU-2058] 404 SAML のサービスが登録されていません: https://sp.example.com")),
        lines.toString
      )
    } yield ()
  }

  test("エラーコードは重ならない") {
    val codes = ErrorCode.values.toList.map(_.code)
    assertEquals(codes.diff(codes.distinct), Nil)
  }
}
