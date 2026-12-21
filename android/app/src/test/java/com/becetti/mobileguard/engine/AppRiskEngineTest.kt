package com.becetti.mobileguard.engine

import com.becetti.mobileguard.core.engine.AppRiskEngine
import com.becetti.mobileguard.core.engine.OfficialRegistry
import com.becetti.mobileguard.core.model.InstalledAppData
import com.becetti.mobileguard.core.model.RiskLevel
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppRiskEngineTest {

    private fun app(
        pkg: String,
        label: String,
        permissions: Set<String> = emptySet(),
        isSystem: Boolean = false,
        installer: String? = "com.android.vending",
        accessibility: Boolean = false,
        deviceAdmin: Boolean = false,
        notificationListener: Boolean = false
    ) = InstalledAppData(
        packageName = pkg,
        label = label,
        permissions = permissions,
        isSystemApp = isSystem,
        installerPackage = installer,
        hasAccessibilityService = accessibility,
        isDeviceAdmin = deviceAdmin,
        isNotificationListener = notificationListener
    )

    @Test
    fun `official BaridiMob package is not flagged as impersonation`() {
        val officialPackage = OfficialRegistry.OFFICIAL_PACKAGES.keys.first()
        val report = AppRiskEngine.analyze(
            app(officialPackage, "BaridiMob", setOf("android.permission.INTERNET"))
        )
        assertFalse(report.impersonatesBankingBrand)
        assertTrue(report.level <= RiskLevel.LOW)
    }

    @Test
    fun `sideloaded fake BaridiMob is critical impersonation`() {
        val report = AppRiskEngine.analyze(
            app(
                pkg = "com.free.baridimob.update",
                label = "BaridiMob Update 2026",
                permissions = setOf(
                    "android.permission.READ_SMS",
                    "android.permission.RECEIVE_SMS",
                    "android.permission.INTERNET",
                    "android.permission.RECEIVE_BOOT_COMPLETED"
                ),
                installer = null,
                accessibility = true
            )
        )
        assertTrue(report.impersonatesBankingBrand)
        assertTrue(report.level >= RiskLevel.HIGH)
        assertTrue(report.signals.any { it.key == "app_banking_impersonation" })
    }

    @Test
    fun `spyware capability stack scores high`() {
        val report = AppRiskEngine.analyze(
            app(
                pkg = "com.example.utility",
                label = "Phone Cleaner Pro",
                permissions = setOf(
                    "android.permission.READ_SMS",
                    "android.permission.RECEIVE_BOOT_COMPLETED",
                    "android.permission.INTERNET"
                ),
                accessibility = true,
                deviceAdmin = true
            )
        )
        assertTrue(report.level >= RiskLevel.HIGH)
        assertTrue(report.signals.any { it.key == "app_spyware_combo" })
    }

    @Test
    fun `ordinary system app stays safe`() {
        val report = AppRiskEngine.analyze(
            app(
                pkg = "com.android.chrome.tap",
                label = "Chrome",
                permissions = setOf("android.permission.CAMERA"),
                isSystem = true
            )
        )
        assertTrue(report.level <= RiskLevel.LOW)
    }

    @Test
    fun `verified malicious package is critical`() {
        val report = AppRiskEngine.analyze(
            app("com.bad.thing", "Something"),
            knownMaliciousPackages = setOf("com.bad.thing")
        )
        assertTrue(report.level == RiskLevel.CRITICAL)
    }

    @Test
    fun `single harmless permission does not create alarm`() {
        val report = AppRiskEngine.analyze(
            app("com.example.notes", "Notes", setOf("android.permission.CAMERA"))
        )
        assertTrue(report.level <= RiskLevel.LOW)
    }
}
