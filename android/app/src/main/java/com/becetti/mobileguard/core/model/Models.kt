package com.becetti.mobileguard.core.model

/**
 * Pure-Kotlin domain models.
 *
 * Nothing in this file (or in `core.engine`) depends on the Android SDK, so the
 * full detection logic can be unit-tested on a plain JVM and reused verbatim
 * by the FastAPI backend scoring service later.
 */

/** Five-band risk scale shared by every engine (SMS, URL, apps, network). */
enum class RiskLevel(val minScore: Int) {
    SAFE(0),
    LOW(20),
    MEDIUM(40),
    HIGH(65),
    CRITICAL(85);

    companion object {
        fun forScore(score: Int): RiskLevel {
            val clamped = score.coerceIn(0, 100)
            return entries.last { clamped >= it.minScore }
        }
    }
}

enum class ThreatCategory {
    BANKING_PHISHING,
    SMS_FRAUD,
    URL_PHISHING,
    MALICIOUS_APP,
    PERMISSION_RISK,
    SPYWARE_RISK
}

/**
 * One evidence item that contributed to a score. [key] is a stable,
 * localisable code (never user-facing on its own); the UI maps keys to
 * Arabic/French/English explanations. [evidence] is the matched fragment,
 * kept short and safe to display (never a credential - see privacy rules).
 */
data class Signal(
    val key: String,
    val weight: Int,
    val evidence: String = ""
)

/** Generic result produced by every analysis engine. */
data class AnalysisResult(
    val score: Int,
    val level: RiskLevel,
    val category: ThreatCategory,
    val signals: List<Signal>,
    val urls: List<String> = emptyList()
) {
    val isDangerous: Boolean get() = level >= RiskLevel.HIGH
    val needsAttention: Boolean get() = level >= RiskLevel.MEDIUM
}

/** Snapshot of one installed application, as consumed by [AppRiskEngine]. */
data class InstalledAppData(
    val packageName: String,
    val label: String,
    val permissions: Set<String>,
    val isSystemApp: Boolean,
    val installerPackage: String?,
    /** SHA-256 of the signing certificate, hex, uppercase. Null if unavailable. */
    val signingCertSha256: String? = null,
    val hasAccessibilityService: Boolean = false,
    val isDeviceAdmin: Boolean = false,
    val isNotificationListener: Boolean = false,
    val targetSdk: Int = 0,
    /** App holds the "draw over other apps" (overlay) permission. */
    val canDrawOverlays: Boolean = false
)

/** A security incident stored locally (Room) and shown in Reports/Defense. */
enum class IncidentStatus {
    /** Detected, awaiting user action. */
    DETECTED,

    /** User opened the guided remediation flow. */
    ACTION_GUIDED,

    /**
     * Remediation was re-checked by the app and verified (e.g. the flagged
     * package is really gone). This is the ONLY state in which the UI may
     * say a threat was neutralised.
     */
    VERIFIED_RESOLVED,

    /** User marked it as a false positive. */
    FALSE_POSITIVE
}
