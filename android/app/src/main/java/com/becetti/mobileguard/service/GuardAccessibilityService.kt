package com.becetti.mobileguard.service

import android.accessibilityservice.AccessibilityService
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.os.Build
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.becetti.mobileguard.BecettiGuardApp
import com.becetti.mobileguard.BuildConfig
import com.becetti.mobileguard.MainActivity
import com.becetti.mobileguard.R
import com.becetti.mobileguard.core.engine.LinkGuardExtractor
import com.becetti.mobileguard.core.engine.OfficialRegistry
import com.becetti.mobileguard.core.engine.OverlayGuard
import com.becetti.mobileguard.core.engine.UrlAnalyzer
import com.becetti.mobileguard.core.model.RiskLevel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Real-time, opt-in guard (user enables it in Android Accessibility
 * settings from the Defense Center; disabled by default). One service,
 * three duties:
 *
 *  1. Flagged-app watch: a scanner-flagged app opened -> instant alert.
 *  2. Overlay guard: any non-system overlay window floating over the
 *     official BaridiMob app -> instant high-priority alert (classic
 *     banking-trojan trick). Reads only window package names here.
 *  3. Link Guard: inside whitelisted chat apps only, visible link text
 *     is extracted and checked with the offline [UrlAnalyzer]; a
 *     HIGH/CRITICAL link raises an alert and is logged by HOST only.
 *
 * Privacy hard rules:
 *  - message bodies are never stored, transmitted or logged — only the
 *    extracted link's host name reaches the incident store,
 *  - SMS content, notifications, passwords and keystrokes are never read,
 *  - it never blocks, kills or modifies other apps - it alerts and the
 *    user decides.
 *
 * Decision logic lives in the pure engines (unit-tested).
 */
class GuardAccessibilityService : AccessibilityService() {

    private val lastAlertAt = mutableMapOf<String, Long>()
    private val linkAlertAt = mutableMapOf<String, Long>()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    private var lastLinkScanAt: Long = 0

    override fun onServiceConnected() {
        super.onServiceConnected()
        GuardNotifications.createChannel(this)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val type = event?.eventType ?: return
        when (type) {
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED -> handleWindowState(event)
            AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED -> handleContentChanged(event)
        }
    }

    private fun handleWindowState(event: AccessibilityEvent) {
        val foreground = event.packageName?.toString() ?: return
        if (foreground == PACKAGE_NAME) return

        val flagged = flaggedPackages()
        val officialBanking = OfficialRegistry.OFFICIAL_PACKAGES.keys

        // 1) Flagged app opened in the foreground.
        val fgDecision = OverlayGuard.evaluate(
            foregroundPackage = foreground,
            overlayPackage = null,
            overlayIsSystemWindow = true,
            officialBankingPackages = officialBanking,
            flaggedPackages = flagged
        )
        if (fgDecision.alert) {
            notifyOnce(
                key = "flagged:$foreground",
                title = getString(R.string.notif_flagged_title),
                body = getString(R.string.notif_flagged_body, fgDecision.detail)
            )
            return
        }

        // 2) Overlay floating over the official banking app.
        if (!officialBanking.contains(foreground)) return
        val overlayPackage = firstOverlayPackage(foreground)
        val decision = OverlayGuard.evaluate(
            foregroundPackage = foreground,
            overlayPackage = overlayPackage,
            overlayIsSystemWindow = false,
            officialBankingPackages = officialBanking,
            flaggedPackages = flagged
        )
        if (decision.alert) {
            notifyOnce(
                key = "overlay:$foreground:${decision.detail}",
                title = getString(R.string.notif_overlay_title),
                body = getString(R.string.notif_overlay_body, decision.detail)
            )
        }
    }

    /**
     * Link Guard: in whitelisted chat apps, extract visible links and run
     * the offline URL analyser. Content-changed events fire very often,
     * so scans are globally throttled; per-host alerts are throttled
     * separately. Only host names are ever logged.
     */
    private fun handleContentChanged(event: AccessibilityEvent) {
        val pkg = event.packageName?.toString() ?: return
        if (pkg !in CHAT_PACKAGES) return
        val now = System.currentTimeMillis()
        if (now - lastLinkScanAt < LINK_SCAN_THROTTLE_MS) return
        lastLinkScanAt = now

        val root = try {
            rootInActiveWindow
        } catch (e: Exception) {
            null
        } ?: return
        val texts = collectVisibleTexts(root)
        if (texts.isEmpty()) return
        val urls = LinkGuardExtractor.extractFromTexts(texts)
        if (urls.isEmpty()) return

        val knownDomains = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getStringSet(KEY_KNOWN_DOMAINS, emptySet())
            .orEmpty()

        for (url in urls) {
            val parsed = UrlAnalyzer.parse(url) ?: continue
            if (OfficialRegistry.isOfficialDomain(parsed.host)) continue
            val result = UrlAnalyzer.analyze(url, knownDomains)
            if (result.level < RiskLevel.HIGH) continue
            val key = "link:${parsed.host}"
            val shouldAlert = synchronized(linkAlertAt) {
                val last = linkAlertAt[key] ?: 0L
                if (now - last < LINK_ALERT_THROTTLE_MS) {
                    false
                } else {
                    linkAlertAt[key] = now
                    true
                }
            }
            if (!shouldAlert) continue
            GuardNotifications.show(
                this,
                getString(R.string.notif_linkguard_title),
                getString(R.string.notif_linkguard_body, parsed.host)
            )
            val repository = (application as? BecettiGuardApp)?.repository
            if (repository != null) {
                serviceScope.launch {
                    repository.logLinkAlert(parsed.host, result.score, result.level, pkg)
                }
            }
        }
    }

    /**
     * Bounded depth-first collection of visible text + content
     * descriptions. Caps keep a pathological window tree from stalling
     * the accessibility callback thread.
     */
    private fun collectVisibleTexts(root: AccessibilityNodeInfo): List<String> {
        val out = mutableListOf<String>()
        val stack = ArrayDeque<AccessibilityNodeInfo>()
        stack.addLast(root)
        var visited = 0
        while (stack.isNotEmpty() && visited < MAX_NODES_SCANNED && out.size < MAX_TEXTS_SCANNED) {
            val node = stack.removeLast()
            visited++
            val text = node.text?.toString()
            if (!text.isNullOrBlank()) out += text
            val desc = node.contentDescription?.toString()
            if (!desc.isNullOrBlank()) out += desc
            for (i in 0 until node.childCount) {
                val child = try {
                    node.getChild(i)
                } catch (e: Exception) {
                    null
                }
                if (child != null) stack.addLast(child)
            }
        }
        return out
    }

    /**
     * Package name of a suspicious overlay window floating over [foreground],
     * or null. Android reports app windows (including WSA overlays from
     * WindowManager TYPE_APPLICATION_OVERLAY) as TYPE_APPLICATION in the
     * accessibility window list, so we look for an application window from
     * another package covering >80% of the foreground window. Only package
     * names and window bounds are read - never content.
     */
    private fun firstOverlayPackage(foreground: String): String? {
        val allWindows = try {
            windows
        } catch (e: Exception) {
            null
        } ?: return null

        fun pkgOf(w: AccessibilityWindowInfo): String? = try {
            w.root?.packageName?.toString()
        } catch (e: Exception) {
            null
        }

        val fgWindow = allWindows.firstOrNull { pkgOf(it) == foreground }
            ?: allWindows.firstOrNull { it.isFocused }
            ?: return null
        val fgBounds = Rect().also { fgWindow.getBoundsInScreen(it) }
        val fgArea = fgBounds.width().toLong() * fgBounds.height().toLong()
        if (fgArea <= 0L) return null

        for (window in allWindows) {
            if (window.type != AccessibilityWindowInfo.TYPE_APPLICATION) continue
            val pkg = pkgOf(window) ?: continue
            if (pkg == foreground || pkg == PACKAGE_NAME) continue
            if (pkg == "android" || pkg == "com.android.systemui") continue
            val bounds = Rect().also { window.getBoundsInScreen(it) }
            val intersection = Rect().apply {
                set(bounds)
                intersect(fgBounds)
            }
            val covered = intersection.width().toLong() * intersection.height().toLong()
            if (covered * 100 > fgArea * 80) return pkg
        }
        return null
    }

    private fun flaggedPackages(): Set<String> =
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getStringSet(KEY_FLAGGED_PACKAGES, emptySet())
            .orEmpty()

    private fun notifyOnce(key: String, title: String, body: String) {
        val now = System.currentTimeMillis()
        val last = lastAlertAt[key] ?: 0L
        if (now - last < THROTTLE_MS) return
        lastAlertAt[key] = now
        GuardNotifications.show(this, title, body)
    }

    override fun onInterrupt() {
        // Nothing to interrupt: we never perform actions on other apps.
    }

    companion object {
        val PACKAGE_NAME: String = BuildConfig.APPLICATION_ID
        const val PREFS_NAME = "becetti_guard_prefs"
        const val KEY_FLAGGED_PACKAGES = "flagged_packages"
        /** Verified blocklist mirrored here by the app for the Link Guard. */
        const val KEY_KNOWN_DOMAINS = "link_guard_known_domains"
        private const val THROTTLE_MS = 60_000L
        private const val LINK_SCAN_THROTTLE_MS = 900L
        private const val LINK_ALERT_THROTTLE_MS = 5 * 60_000L
        private const val MAX_NODES_SCANNED = 250
        private const val MAX_TEXTS_SCANNED = 60

        /** Chat/messaging apps whose visible links the Link Guard checks. */
        val CHAT_PACKAGES: Set<String> = setOf(
            "com.whatsapp",
            "com.whatsapp.w4b",
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "com.viber.voip",
            "org.thoughtcrime.securesms",
            "com.facebook.orca",
            "com.instagram.android",
            "com.google.android.apps.messaging",
            "com.android.messaging",
            "com.samsung.android.messaging"
        )
    }
}

object GuardNotifications {

    private const val CHANNEL_ID = "becetti_guard_alerts"

    fun createChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = context.getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.guard_alert_channel_name),
                NotificationManager.IMPORTANCE_HIGH
            ).apply { description = context.getString(R.string.guard_alert_channel_desc) }
            manager.createNotificationChannel(channel)
        }
    }

    fun show(context: Context, title: String, body: String) {
        createChannel(context)
        val openApp = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pending = PendingIntent.getActivity(
            context,
            title.hashCode(),
            openApp,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setContentIntent(pending)
            .setAutoCancel(true)
            .build()
        try {
            NotificationManagerCompat.from(context).notify(title.hashCode(), notification)
        } catch (e: SecurityException) {
            // POST_NOTIFICATIONS not granted (Android 13+): alert is dropped,
            // the in-app Defense Center still shows the incident history.
        }
    }
}
