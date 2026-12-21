package com.becetti.mobileguard.engine

import com.becetti.mobileguard.core.engine.AppRiskEngine
import com.becetti.mobileguard.core.engine.OverlayGuard
import com.becetti.mobileguard.core.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OverlayGuardTest {

    private val official = setOf("ru.bpc.mobilebank.bpc")
    private val flagged = setOf("com.evil.overlay")

    @Test
    fun `unknown overlay over official BaridiMob alerts`() {
        val decision = OverlayGuard.evaluate(
            foregroundPackage = "ru.bpc.mobilebank.bpc",
            overlayPackage = "com.anychat.popup",
            overlayIsSystemWindow = false,
            officialBankingPackages = official,
            flaggedPackages = flagged
        )
        assertTrue(decision.alert)
        assertEquals(OverlayGuard.AlertKind.OVERLAY_ON_BANKING_APP, decision.kind)
    }

    @Test
    fun `flagged overlay over banking is the critical kind`() {
        val decision = OverlayGuard.evaluate(
            "ru.bpc.mobilebank.bpc", "com.evil.overlay", false, official, flagged
        )
        assertEquals(OverlayGuard.AlertKind.FLAGGED_APP_OVERLAY_ON_BANKING, decision.kind)
    }

    @Test
    fun `flagged app opened in foreground alerts`() {
        val decision = OverlayGuard.evaluate(
            "com.evil.overlay", null, false, official, flagged
        )
        assertTrue(decision.alert)
        assertEquals(OverlayGuard.AlertKind.FLAGGED_APP_IN_FOREGROUND, decision.kind)
    }

    @Test
    fun `system overlay over banking does not alert`() {
        val decision = OverlayGuard.evaluate(
            "ru.bpc.mobilebank.bpc", "com.android.systemui", true, official, flagged
        )
        assertFalse(decision.alert)
    }

    @Test
    fun `overlay over a harmless app does not alert`() {
        val decision = OverlayGuard.evaluate(
            "com.example.notes", "com.anychat.popup", false, official, flagged
        )
        assertFalse(decision.alert)
    }

    @Test
    fun `overlay-capable app with accessibility scores as hijack risk`() {
        val app = com.becetti.mobileguard.core.model.InstalledAppData(
            packageName = "com.example.floaty",
            label = "Floaty Helper",
            permissions = setOf("android.permission.SYSTEM_ALERT_WINDOW"),
            isSystemApp = false,
            installerPackage = null,
            hasAccessibilityService = true,
            canDrawOverlays = true
        )
        val report = AppRiskEngine.analyze(app)
        assertTrue(report.level >= RiskLevel.MEDIUM)
        assertTrue(report.signals.any { it.key == "app_overlay_accessibility_combo" })
    }
}
