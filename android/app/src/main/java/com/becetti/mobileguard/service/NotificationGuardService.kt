package com.becetti.mobileguard.service

import android.app.Notification
import android.content.Context
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import com.becetti.mobileguard.BecettiGuardApp
import com.becetti.mobileguard.BuildConfig
import com.becetti.mobileguard.R
import com.becetti.mobileguard.core.engine.LinkGuardExtractor
import com.becetti.mobileguard.core.engine.OfficialRegistry
import com.becetti.mobileguard.core.engine.UrlAnalyzer
import com.becetti.mobileguard.core.model.RiskLevel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Notification Guard (opt-in): the user enables this service in Android
 * Notification Access settings. Scam campaigns reach Algerian users as
 * notifications ("your Edahabia card is blocked, verify here: …") long
 * before they open SMS.
 *
 * What it does:
 *  - for each new notification, extracts visible links from title/text,
 *  - checks them with the same offline [UrlAnalyzer] (+ verified domains),
 *  - HIGH/CRITICAL links raise an instant alert and a local incident.
 *
 * Privacy hard rules (notifications can contain OTP codes!):
 *  - notification title/text are NEVER stored, logged or transmitted,
 *  - only the risky link's HOST reaches the incident store,
 *  - our own notifications and Android system notifications are skipped,
 *  - the service can be revoked instantly in system settings.
 *
 * This service is disabled by default at the OS level: nothing runs
 * until the user explicitly allows Notification Access for BECETTI.
 */
class NotificationGuardService : NotificationListenerService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val alertAtByHost = mutableMapOf<String, Long>()

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val notification = sbn?.notification ?: return
        val sourcePackage = sbn.packageName ?: return
        if (sourcePackage == BuildConfig.APPLICATION_ID) return
        if (sourcePackage == "android") return

        val extras = notification.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val body = bigText?.takeIf { it.isNotBlank() } ?: text
        val combined = "$title $body"
        if (combined.length < 8) return

        val urls = LinkGuardExtractor.extractUrls(combined)
        if (urls.isEmpty()) return

        val knownDomains = getSharedPreferences(
            GuardAccessibilityService.PREFS_NAME, Context.MODE_PRIVATE
        ).getStringSet(GuardAccessibilityService.KEY_KNOWN_DOMAINS, emptySet())
            .orEmpty()

        val now = System.currentTimeMillis()
        for (url in urls) {
            val parsed = UrlAnalyzer.parse(url) ?: continue
            if (OfficialRegistry.isOfficialDomain(parsed.host)) continue
            val result = UrlAnalyzer.analyze(url, knownDomains)
            if (result.level < RiskLevel.HIGH) continue

            val key = "notif:${parsed.host}"
            val shouldAlert = synchronized(alertAtByHost) {
                val last = alertAtByHost[key] ?: 0L
                if (now - last < ALERT_THROTTLE_MS) {
                    false
                } else {
                    alertAtByHost[key] = now
                    true
                }
            }
            if (!shouldAlert) continue

            GuardNotifications.show(
                this,
                getString(R.string.notif_notguard_title),
                getString(R.string.notif_notguard_body, parsed.host)
            )
            val repository = (application as? BecettiGuardApp)?.repository
            if (repository != null) {
                serviceScope.launch {
                    repository.logNotificationAlert(
                        parsed.host, result.score, result.level, sourcePackage
                    )
                }
            }
        }
    }

    companion object {
        private const val ALERT_THROTTLE_MS = 5 * 60_000L
    }
}
