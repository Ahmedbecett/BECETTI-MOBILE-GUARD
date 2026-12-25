package com.becetti.mobileguard.core.engine

import com.becetti.mobileguard.core.model.InstalledAppData
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.core.model.Signal

/**
 * Deterministic installed-app risk auditor (fully offline).
 *
 * Combines independent indicators - banking-brand impersonation, dangerous
 * permission combinations, accessibility/device-admin/notification-listener
 * abuse potential, sideloading - and a verified threat-intelligence package
 * list. A single generic permission never produces a CRITICAL verdict:
 * only confirmed intelligence hits, impersonation, or a stack of spyware
 * capabilities do.
 *
 * The engine recommends; the user (via Android Settings) decides. It never
 * kills processes, hides apps or claims a device is "cleaned".
 */
object AppRiskEngine {

    private const val PLAY_STORE_INSTALLER = "com.android.vending"

    private val DANGEROUS = mapOf(
        "android.permission.READ_SMS" to 15,
        "android.permission.RECEIVE_SMS" to 12,
        "android.permission.SEND_SMS" to 18,
        "android.permission.READ_CONTACTS" to 8,
        "android.permission.READ_CALL_LOG" to 8,
        "android.permission.RECORD_AUDIO" to 10,
        "android.permission.CAMERA" to 6,
        "android.permission.ACCESS_FINE_LOCATION" to 8,
        "android.permission.SYSTEM_ALERT_WINDOW" to 15,
        "android.permission.REQUEST_INSTALL_PACKAGES" to 18,
        "android.permission.BIND_DEVICE_ADMIN" to 10,
        "android.permission.RECEIVE_BOOT_COMPLETED" to 5,
        "android.permission.INSTALL_PACKAGES" to 20,
        // Service-binding capabilities: an app declaring these can read
        // screen content / notifications / autofill credentials. Declared
        // here even though Android usually surfaces them via the enabled
        // -services settings - some spyware requests them explicitly.
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to 20,
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to 16,
        "android.permission.BIND_AUTOFILL_SERVICE" to 12,
        "android.permission.PACKAGE_USAGE_STATS" to 12,
        "android.permission.ACCESS_BACKGROUND_LOCATION" to 12,
        "android.permission.QUERY_ALL_PACKAGES" to 10,
        "android.permission.CALL_PHONE" to 8,
        "android.permission.READ_EXTERNAL_STORAGE" to 8,
        "android.permission.READ_PHONE_STATE" to 6,
        "android.permission.WRITE_EXTERNAL_STORAGE" to 6,
        "android.permission.FOREGROUND_SERVICE" to 4
    )

    data class Report(
        val app: InstalledAppData,
        val score: Int,
        val level: RiskLevel,
        val signals: List<Signal>,
        val impersonatesBankingBrand: Boolean
    ) {
        val needsAction: Boolean get() = level >= RiskLevel.MEDIUM
    }

    /**
     * @param knownMaliciousPackages verified threat-intel package ids.
     *        Only verified entries count as CRITICAL on their own.
     * @param officialCerts package -> accepted SHA-256 fingerprints. Empty
     *        by default: an official package with an unknown fingerprint is
     *        reported as unverified, not malicious.
     */
    fun analyze(
        app: InstalledAppData,
        knownMaliciousPackages: Set<String> = emptySet(),
        officialCerts: Map<String, Set<String>> = OfficialRegistry.OFFICIAL_CERT_SHA256
    ): Report {
        val signals = mutableListOf<Signal>()
        val normalizedLabel = TextNormalizer.normalize(app.label)
        val normalizedPackage = app.packageName.lowercase().replace('_', '.')

        // 1) Verified threat-intelligence package hit.
        if (knownMaliciousPackages.contains(app.packageName)) {
            signals += Signal("app_known_malicious_package", 92, app.packageName)
        }

        // 2) Banking-brand impersonation.
        val impersonation = OfficialRegistry.impersonatesBankingBrand(
            normalizedLabel + " " + normalizedPackage,
            app.packageName
        )
        if (impersonation) {
            signals += Signal("app_banking_impersonation", 60, app.label)
        }

        // 3) Official package, unexpected signing certificate (only when a
        //    fingerprint has actually been recorded and verified).
        val expectedCerts = officialCerts[app.packageName]
        if (expectedCerts != null && expectedCerts.isNotEmpty() &&
            app.signingCertSha256 != null &&
            !expectedCerts.contains(app.signingCertSha256.uppercase())
        ) {
            signals += Signal("app_official_package_bad_signature", 90, app.packageName)
        }

        // 4) Powerful capabilities - scored individually, then as combos.
        var accessibilityWeight = 0
        if (app.hasAccessibilityService) {
            accessibilityWeight = if (
                app.permissions.contains("android.permission.READ_SMS") ||
                app.permissions.contains("android.permission.RECEIVE_SMS")
            ) 32 else 22
            signals += Signal("app_accessibility_service", accessibilityWeight, app.packageName)
        }
        if (app.isDeviceAdmin) {
            signals += Signal("app_device_admin", 20, app.packageName)
        }
        if (app.isNotificationListener) {
            signals += Signal(
                "app_notification_listener",
                if (app.permissions.contains("android.permission.RECEIVE_SMS")) 22 else 14,
                app.packageName
            )
        }
        if (app.hasAccessibilityService && app.isNotificationListener) {
            // Both god-mode readers at once: uncommon outside spyware.
            signals += Signal("app_accessibility_notification_combo", 15, app.packageName)
        }
        if (app.canDrawOverlays && !app.isSystemApp) {
            // Overlay capability is the classic banking-trojan delivery:
            // draw a fake login over the real BaridiMob window.
            signals += Signal("app_draws_overlays", 12, app.packageName)
            if (app.hasAccessibilityService) {
                signals += Signal("app_overlay_accessibility_combo", 18, app.packageName)
            }
        }

        app.permissions.forEach { permission ->
            val weight = DANGEROUS[permission]
            if (weight != null && !app.isSystemApp) {
                signals += Signal("perm_${permission.substringAfterLast('.').lowercase()}", weight, permission)
            }
        }

        // Classic spyware capability stack: read messages + auto-start +
        // reach the network (or hooking via accessibility).
        val spywareStack = app.permissions.contains("android.permission.READ_SMS") &&
            app.permissions.contains("android.permission.RECEIVE_BOOT_COMPLETED") &&
            app.permissions.contains("android.permission.INTERNET") &&
            (app.hasAccessibilityService || app.isNotificationListener)
        if (spywareStack) {
            signals += Signal("app_spyware_combo", 30, app.packageName)
        }

        // 5) Sideloaded banking-looking app: brand + not from Play + not system.
        val sideloaded = !app.isSystemApp &&
            app.installerPackage != null &&
            app.installerPackage != PLAY_STORE_INSTALLER
        if (impersonation && sideloaded) {
            signals += Signal("app_sideloaded_banking_lookalike", 25, app.installerPackage.orEmpty())
        } else if (sideloaded && app.permissions.size >= 8) {
            signals += Signal("app_sideloaded_many_permissions", 10, app.installerPackage.orEmpty())
        }

        val score = signals.sumOf { it.weight }.coerceIn(0, 100)
        return Report(
            app = app,
            score = score,
            level = RiskLevel.forScore(score),
            signals = signals.sortedByDescending { it.weight },
            impersonatesBankingBrand = impersonation
        )
    }

    /** Human-readable dangerous-permission names for the auditor screen. */
    fun describePermission(permission: String): String = when (permission) {
        "android.permission.READ_SMS" -> "Read SMS messages"
        "android.permission.RECEIVE_SMS" -> "Receive SMS messages"
        "android.permission.SEND_SMS" -> "Send SMS messages"
        "android.permission.READ_CONTACTS" -> "Read contacts"
        "android.permission.READ_CALL_LOG" -> "Read call log"
        "android.permission.RECORD_AUDIO" -> "Record audio"
        "android.permission.CAMERA" -> "Use camera"
        "android.permission.ACCESS_FINE_LOCATION" -> "Precise location"
        "android.permission.SYSTEM_ALERT_WINDOW" -> "Draw over other apps"
        "android.permission.REQUEST_INSTALL_PACKAGES" -> "Install other apps"
        "android.permission.RECEIVE_BOOT_COMPLETED" -> "Start at boot"
        "android.permission.INTERNET" -> "Network access"
        "android.permission.BIND_ACCESSIBILITY_SERVICE" -> "Accessibility service binding (screen reading)"
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" -> "Notification listener binding (reads notifications)"
        "android.permission.BIND_AUTOFILL_SERVICE" -> "Autofill service binding (form credentials)"
        "android.permission.PACKAGE_USAGE_STATS" -> "Usage statistics access"
        "android.permission.ACCESS_BACKGROUND_LOCATION" -> "Background location"
        "android.permission.QUERY_ALL_PACKAGES" -> "See all installed apps"
        "android.permission.CALL_PHONE" -> "Place phone calls"
        "android.permission.READ_EXTERNAL_STORAGE" -> "Read shared storage"
        "android.permission.READ_PHONE_STATE" -> "Phone state / identifiers"
        "android.permission.WRITE_EXTERNAL_STORAGE" -> "Write shared storage"
        "android.permission.FOREGROUND_SERVICE" -> "Foreground service"
        else -> permission.substringAfterLast('.')
    }
}
