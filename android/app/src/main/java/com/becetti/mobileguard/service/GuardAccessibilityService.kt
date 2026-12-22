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
import android.view.accessibility.AccessibilityWindowInfo
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.becetti.mobileguard.BuildConfig
import com.becetti.mobileguard.MainActivity
import com.becetti.mobileguard.R
import com.becetti.mobileguard.core.engine.OfficialRegistry
import com.becetti.mobileguard.core.engine.OverlayGuard

/**
 * Real-time, opt-in anti-hijack guard (user enables it in Android
 * Accessibility settings from the Defense Center; disabled by default).
 *
 * What it does:
 *  - watches which app is in the foreground (window-state events),
 *  - if a flagged app (scanner HIGH/CRITICAL) is opened -> instant alert,
 *  - if ANY non-system overlay window floats over the official BaridiMob
 *    app -> instant high-priority alert (classic banking-trojan trick).
 *
 * Privacy hard rules:
 *  - it reads ONLY package names of windows (to identify overlays),
 *  - it never reads text, screen content, SMS, notifications or keystrokes,
 *  - it never blocks, kills or modifies other apps - it alerts and the
 *    user decides.
 *
 * Decision logic lives in the pure [OverlayGuard] engine (unit-tested).
 */
class GuardAccessibilityService : AccessibilityService() {

    private val lastAlertAt = mutableMapOf<String, Long>()

    override fun onServiceConnected() {
        super.onServiceConnected()
        GuardNotifications.createChannel(this)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event?.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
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
        private const val THROTTLE_MS = 60_000L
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
