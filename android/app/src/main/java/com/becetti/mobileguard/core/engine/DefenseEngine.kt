package com.becetti.mobileguard.core.engine

import com.becetti.mobileguard.core.model.AnalysisResult
import com.becetti.mobileguard.core.model.RiskLevel

/**
 * Active Defense planning.
 *
 * This engine turns detections into *supported* containment actions.
 * Everything here respects Android's security model: the app opens the
 * relevant system settings / uninstall flow and the user confirms. It never
 * attempts root exploits, hidden process killing, stealth surveillance or
 * bypassing Android protections - and it never reports success until
 * [verifyAppRemoved] (or an equivalent re-check) confirms the outcome.
 */
object DefenseEngine {

    enum class DefenseActionType {
        NOTIFY_USER,
        OPEN_APP_DETAILS,
        OPEN_UNINSTALL_FLOW,
        OPEN_ACCESSIBILITY_SETTINGS,
        OPEN_DEVICE_ADMIN_SETTINGS,
        OPEN_NOTIFICATION_LISTENER_SETTINGS,
        ADD_TO_LOCAL_BLOCKLIST,
        GUIDE_BANKING_RECOVERY,
        GENERATE_INCIDENT_REPORT
    }

    data class DefenseAction(
        val type: DefenseActionType,
        /** Stable key the UI localises (Arabic/French/English). */
        val titleKey: String,
        val packageName: String? = null,
        val domain: String? = null,
        val requiresUserConfirmation: Boolean = true
    )

    /** Where an emergency situation sits - the recovery path differs per scope. */
    enum class EmergencyScope {
        /** Threat lives in one app on this device. */
        APPLICATION_LEVEL,

        /** Banking credentials may have been exposed - account recovery first. */
        ACCOUNT_COMPROMISE_RISK,

        /** Spyware-grade capabilities present - treat device as untrusted. */
        DEVICE_COMPROMISE_SUSPECTED
    }

    fun planForApp(report: AppRiskEngine.Report): List<DefenseAction> {
        if (report.level < RiskLevel.MEDIUM) return emptyList()
        val pkg = report.app.packageName
        val actions = mutableListOf(
            DefenseAction(DefenseActionType.NOTIFY_USER, "defense_notify", pkg),
            DefenseAction(DefenseActionType.OPEN_APP_DETAILS, "defense_open_app_details", pkg)
        )
        if (report.app.hasAccessibilityService) {
            actions += DefenseAction(
                DefenseActionType.OPEN_ACCESSIBILITY_SETTINGS,
                "defense_review_accessibility", pkg
            )
        }
        if (report.app.isDeviceAdmin) {
            actions += DefenseAction(
                DefenseActionType.OPEN_DEVICE_ADMIN_SETTINGS,
                "defense_review_device_admin", pkg
            )
        }
        if (report.app.isNotificationListener) {
            actions += DefenseAction(
                DefenseActionType.OPEN_NOTIFICATION_LISTENER_SETTINGS,
                "defense_review_notification_access", pkg
            )
        }
        if (report.level >= RiskLevel.HIGH || report.impersonatesBankingBrand) {
            actions += DefenseAction(DefenseActionType.OPEN_UNINSTALL_FLOW, "defense_uninstall", pkg)
            actions += DefenseAction(DefenseActionType.GENERATE_INCIDENT_REPORT, "defense_report", pkg)
        }
        if (report.impersonatesBankingBrand) {
            actions += DefenseAction(DefenseActionType.GUIDE_BANKING_RECOVERY, "defense_banking_recovery", pkg)
        }
        return actions
    }

    fun planForMessage(result: AnalysisResult): List<DefenseAction> {
        if (result.level < RiskLevel.MEDIUM) return emptyList()
        val actions = mutableListOf(
            DefenseAction(DefenseActionType.NOTIFY_USER, "defense_notify"),
            DefenseAction(DefenseActionType.GENERATE_INCIDENT_REPORT, "defense_report")
        )
        result.urls.forEach { url ->
            val host = UrlAnalyzer.parse(url)?.host ?: return@forEach
            actions += DefenseAction(
                DefenseActionType.ADD_TO_LOCAL_BLOCKLIST,
                "defense_block_domain_locally",
                domain = host
            )
        }
        val banking = result.signals.any { it.key.contains("banking") }
        if (banking) {
            actions += DefenseAction(DefenseActionType.GUIDE_BANKING_RECOVERY, "defense_banking_recovery")
        }
        return actions
    }

    fun classifyEmergency(
        appReports: List<AppRiskEngine.Report>,
        messageResults: List<AnalysisResult>
    ): EmergencyScope {
        val spywareGrade = appReports.any { report ->
            report.app.hasAccessibilityService && report.app.isDeviceAdmin &&
                report.level >= RiskLevel.HIGH
        }
        if (spywareGrade) return EmergencyScope.DEVICE_COMPROMISE_SUSPECTED

        val bankingDanger = appReports.any { it.impersonatesBankingBrand && it.level >= RiskLevel.HIGH } ||
            messageResults.any {
                it.level >= RiskLevel.HIGH && it.signals.any { s -> s.key.contains("banking") }
            }
        return if (bankingDanger) {
            EmergencyScope.ACCOUNT_COMPROMISE_RISK
        } else {
            EmergencyScope.APPLICATION_LEVEL
        }
    }

    /**
     * The ONLY success test for app remediation: the package must actually
     * be absent from a fresh installed-packages scan. Callers must not show
     * "device cleaned" wording unless this returns true.
     */
    fun verifyAppRemoved(packageName: String, currentlyInstalledPackages: Set<String>): Boolean =
        !currentlyInstalledPackages.contains(packageName)
}
