package com.becetti.mobileguard.service

import android.accessibilityservice.AccessibilityService
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityWindowInfo
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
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
        val overlayPackage = firstOverlayPackage()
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
     * Package name of the first application-overlay window, or null.
     * Only the window's package is read - never its content.
     */
    private fun firstOverlayPackage(): String? {
        val windows = try {
            windows
        } catch (e: Exception) {
            null
        } ?: return null
        for (window in windows) {
            if (window.type == AccessibilityWindowInfo.TYPE_APPLICATION_OVERLAY) {
                val pkg = try {
                    window.root?.packageName?.toString()
                } catch (e: Exception) {
                    null
                }
                if (!pkg.isNullOrBlank() && pkg != PACKAGE_NAME) return pkg
            }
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
        const val PACKAGE_NAME = "com.becetti.mobileguard"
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
