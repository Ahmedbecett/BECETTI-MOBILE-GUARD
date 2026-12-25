package com.becetti.mobileguard.core.engine

import com.becetti.mobileguard.core.model.RiskLevel

/**
 * Detects well-known remote-control / remote-access applications.
 *
 * Context (Algeria BaridiMob scams): fraudsters talk victims into installing
 * AnyDesk/TeamViewer "to help activate the Edahabia card", then watch the
 * victim type their PIN and approve transfers in real time. Presence of
 * such an app is not proof of misuse (legitimate IT support exists), so the
 * verdict is a risk signal the UI presents with clear guidance — never an
 * automatic accusation, and never a block.
 *
 * Pure logic only: the Android layer supplies the installed/running package
 * lists (PackageManager + ActivityManager), this object judges them.
 */
object RemoteAccessDetector {

    /** package id -> display name for known remote-access tools. */
    val KNOWN_REMOTE_ACCESS_PACKAGES: Map<String, String> = linkedMapOf(
        "com.anydesk.anydeskandroid" to "AnyDesk",
        "com.teamviewer.teamviewer.market.mobile" to "TeamViewer",
        "com.sand.airdroid" to "AirDroid",
        "com.sand.airmirror" to "AirMirror",
        "com.koushikdutta.vysor" to "Vysor",
        "com.google.chromeremotedesktop" to "Chrome Remote Desktop",
        "com.microsoft.rdp" to "Microsoft Remote Desktop",
        "com.splashtop.remote.pad.v2" to "Splashtop"
    )

    data class Finding(
        val packageName: String,
        val displayName: String,
        val installed: Boolean,
        val running: Boolean
    )

    data class Report(
        val findings: List<Finding>,
        val score: Int,
        val level: RiskLevel
    ) {
        val hasAny: Boolean get() = findings.isNotEmpty()
        val hasRunning: Boolean get() = findings.any { it.running }
    }

    /**
     * @param installedPackages every package id visible to PackageManager
     * @param runningPackages package ids with a live main process
     *        (ActivityManager.getRunningAppProcesses processName values)
     */
    fun assess(installedPackages: Set<String>, runningPackages: Set<String>): Report {
        val findings = KNOWN_REMOTE_ACCESS_PACKAGES.entries.mapNotNull { (pkg, name) ->
            val isInstalled = pkg in installedPackages
            val isRunning = pkg in runningPackages
            if (!isInstalled && !isRunning) {
                null
            } else {
                Finding(pkg, name, isInstalled, isRunning)
            }
        }
        var score = 0
        findings.forEach { finding ->
            score += if (finding.running) 70 else 40
        }
        score = score.coerceIn(0, 100)
        return Report(
            findings = findings,
            score = score,
            level = RiskLevel.forScore(score)
        )
    }
}
