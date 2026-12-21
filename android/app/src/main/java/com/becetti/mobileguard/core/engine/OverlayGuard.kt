package com.becetti.mobileguard.core.engine

/**
 * Pure decision logic for the real-time overlay / anti-hijack guard.
 *
 * The Android AccessibilityService (see `service/GuardAccessibilityService`)
 * feeds it live window events; this object decides whether the combination
 * is dangerous. Keeping the decision pure makes the anti-hijack rules
 * unit-testable on a plain JVM.
 *
 * Attacks covered:
 *  - **Overlay injection over a banking app**: a non-official app floats a
 *    window (TYPE_APPLICATION_OVERLAY) over the official BaridiMob app to
 *    steal credentials/taps.
 *  - **Flagged app in foreground**: an app the scanner already judged
 *    HIGH/CRITICAL (impersonator/spyware-grade) being opened.
 *  - **Flagged app overlaying banking**: a flagged package drawing over the
 *    official banking app.
 *
 * The guard only *alerts* (high-priority notification). It never reads
 * window content (`canRetrieveWindowContent=false`) and never blocks or
 * kills anything it has no right to touch.
 */
object OverlayGuard {

    enum class AlertKind {
        OVERLAY_ON_BANKING_APP,
        FLAGGED_APP_OVERLAY_ON_BANKING,
        FLAGGED_APP_IN_FOREGROUND,
        NONE
    }

    data class Decision(val alert: Boolean, val kind: AlertKind, val detail: String = "")

    private val SYSTEM_PACKAGES = setOf("android", "com.android.systemui")

    fun evaluate(
        foregroundPackage: String?,
        overlayPackage: String?,
        overlayIsSystemWindow: Boolean,
        officialBankingPackages: Set<String>,
        flaggedPackages: Set<String>
    ): Decision {
        val foreground = foregroundPackage?.takeIf { it.isNotBlank() }
        if (foreground == null) return Decision(false, AlertKind.NONE)

        val bankingInForeground = officialBankingPackages.contains(foreground)

        // A known-bad app was just opened.
        if (flaggedPackages.contains(foreground)) {
            return Decision(
                alert = true,
                kind = AlertKind.FLAGGED_APP_IN_FOREGROUND,
                detail = foreground
            )
        }

        val overlay = overlayPackage?.takeIf { it.isNotBlank() }
        if (overlay == null || overlay == foreground) return Decision(false, AlertKind.NONE)
        if (overlayIsSystemWindow || SYSTEM_PACKAGES.contains(overlay)) {
            return Decision(false, AlertKind.NONE)
        }

        if (bankingInForeground && flaggedPackages.contains(overlay)) {
            return Decision(
                alert = true,
                kind = AlertKind.FLAGGED_APP_OVERLAY_ON_BANKING,
                detail = overlay
            )
        }

        if (bankingInForeground) {
            return Decision(
                alert = true,
                kind = AlertKind.OVERLAY_ON_BANKING_APP,
                detail = overlay
            )
        }

        return Decision(false, AlertKind.NONE)
    }
}
