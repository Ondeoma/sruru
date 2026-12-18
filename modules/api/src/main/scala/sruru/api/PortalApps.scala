package sruru.api

import cats.effect.*
import cats.syntax.all.*
import sruru.core.*
import sruru.db.*
import sruru.shared.*

/**
 * ポータルに出すアプリ（その人が使えるもので、起動の URL があるもの）. 本人が並べ替えた順. 並べ替えた後に増えたアプリは後ろに名前の順.
 * sruru のポータル（/api/me/apps）と、sbirds のサービスのヘッダーのアプリの切り替え（/api/sso/apps）で同じものを出す.
 */
final class PortalApps(apps: AppStore, dir: Directory) {

  /** absolute なら、アイコンの URL を sruru の URL から始まる形にする（別のオリジンのサービスの画面で出すため）. */
  def of(u: User, m: Membership, absolute: Boolean = false): IO[List[AppBriefDto]] =
    (
      apps.all,
      apps.allAccessGroups,
      apps.appOrder(u.id),
      apps.displayNames(m.ids),
      apps.displayLogos(m.ids),
      dir.baseUrl
    ).mapN {
      (as, access, order, names, logos, base) =>
        val pos = order.zipWithIndex.toMap
        def abs(url: String) = if (absolute && url.startsWith("/")) base + url else url
        as.filter(a =>
          a.enabled && a.showInPortal && (!a.restrictAccess || access.getOrElse(a.id, Nil).exists(m.ids.contains))
        )
          .map { a =>
            // グループごとの表示名・ロゴの上書き
            val b = LoginService.appBrief(a.copy(name = names.getOrElse(a.id, a.name)), base)
            val withLogo = logos.get(a.id).fold(b)(l => b.copy(iconUrl = Some(s"/brand-logos/$l")))
            withLogo.copy(iconUrl = withLogo.iconUrl.map(abs))
          }.filter(_.launchUrl.isDefined)
          .zipWithIndex.sortBy((a, i) => (pos.getOrElse(a.id, Int.MaxValue), i)).map(_._1)
    }
}
