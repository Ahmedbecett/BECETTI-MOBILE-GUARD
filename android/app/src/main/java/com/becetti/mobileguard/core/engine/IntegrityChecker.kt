package com.becetti.mobileguard.core.engine

/**
 * Verifies that the official banking app on the device is really the
 * official one: expected package id + signing-certificate fingerprint +
 * Play Store installer.
 *
 * Honesty rule (same as AppRiskEngine): until a fingerprint has been
 * recorded for a package in [OfficialRegistry.OFFICIAL_CERT_SHA256], a
 * mismatch can never be claimed — the verdict is UNKNOWN_FINGERPRINT and
 * the UI shows the device's actual fingerprint so it can be compared
 * against the bank's published one / recorded for future checks.
 *
 * Pure logic; Android reads happen in DeviceScanner.
 */
object IntegrityChecker {

    const val PLAY_STORE_INSTALLER = "com.android.vending"

    enum class Verdict {
        /** Official package present, fingerprint recorded and matches. */
        OFFICIAL_VERIFIED,

        /** Official package present but fingerprint does not match the recorded one. */
        OFFICIAL_BAD_SIGNATURE,

        /** Official package present; no fingerprint recorded yet to compare against. */
        OFFICIAL_UNVERIFIED_FINGERPRINT,

        /** Official package id is not installed at all. */
        NOT_INSTALLED
    }

    /** Facts collected on-device for one official package id. */
    data class AppFacts(
        val packageName: String,
        val serviceName: String,
        val installed: Boolean,
        /** SHA-256 of the installed signing certificate (uppercase hex), if readable. */
        val certSha256: String? = null,
        val installerPackage: String? = null
    ) {
        val installedFromPlay: Boolean get() = installerPackage == PLAY_STORE_INSTALLER
    }

    data class AppReport(
        val facts: AppFacts,
        val verdict: Verdict,
        /**
         * True when the package is installed but NOT from Google Play.
         * The official BaridiMob is Play-only, so a sideloaded copy of the
         * official package id is a strong tampering signal on its own.
         */
        val suspiciousInstaller: Boolean
    )

    fun assess(facts: AppFacts): AppReport {
        if (!facts.installed) {
            return AppReport(facts, Verdict.NOT_INSTALLED, suspiciousInstaller = false)
        }
        val expected = OfficialRegistry.OFFICIAL_CERT_SHA256[facts.packageName]
        val verdict = when {
            expected.isNullOrEmpty() -> Verdict.OFFICIAL_UNVERIFIED_FINGERPRINT
            facts.certSha256 != null &&
                expected.any { it.equals(facts.certSha256, ignoreCase = true) } ->
                Verdict.OFFICIAL_VERIFIED
            else -> Verdict.OFFICIAL_BAD_SIGNATURE
        }
        return AppReport(
            facts = facts,
            verdict = verdict,
            suspiciousInstaller = !facts.installedFromPlay
        )
    }

    fun assessAll(allFacts: List<AppFacts>): List<AppReport> = allFacts.map { assess(it) }
}
