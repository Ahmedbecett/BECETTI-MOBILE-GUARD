package com.becetti.mobileguard.data.repository

import com.becetti.mobileguard.core.engine.AppRiskEngine
import com.becetti.mobileguard.core.engine.DefenseEngine
import com.becetti.mobileguard.core.engine.SmsFraudEngine
import com.becetti.mobileguard.core.engine.UrlAnalyzer
import com.becetti.mobileguard.core.model.AnalysisResult
import com.becetti.mobileguard.core.model.IncidentStatus
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.data.device.DeviceScanner
import com.becetti.mobileguard.data.local.GuardDatabase
import com.becetti.mobileguard.data.local.IncidentEntity
import com.becetti.mobileguard.data.local.ThreatDomainEntity
import com.becetti.mobileguard.data.local.ThreatPackageEntity
import com.becetti.mobileguard.data.remote.ThreatIntelClient
import com.becetti.mobileguard.service.vpn.BlockEvent
import com.becetti.mobileguard.service.vpn.BlockKind
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext

/**
 * Coordinates engines, device scanning and local persistence.
 *
 * Privacy rules enforced here:
 *  - Channel/content previews stored in incidents are truncated to 80
 *    chars and stripped of long digit runs (card-number-shaped), because
 *    pasted SMS bodies might contain personal data.
 *  - Nothing is uploaded by this class except the optional, explicit
 *    threat-intel *download*. User reports are a separate, opt-in action.
 */
class GuardRepository(
    private val database: GuardDatabase,
    private val scanner: DeviceScanner,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    val incidents: Flow<List<IncidentEntity>> = database.incidentDao().observeAll()
    val verifiedDomains: Flow<List<String>> = database.threatIntelDao().observeVerifiedDomains()
    val verifiedPackages: Flow<List<String>> = database.threatIntelDao().observeVerifiedPackages()

    suspend fun analyzeMessage(text: String): AnalysisResult = withContext(ioDispatcher) {
        val known = database.threatIntelDao().observeVerifiedDomains().first().toSet()
        val result = SmsFraudEngine.analyze(text, knownMaliciousHosts = known)
        if (result.level >= RiskLevel.MEDIUM) {
            database.incidentDao().insert(
                IncidentEntity(
                    timestampMillis = System.currentTimeMillis(),
                    category = result.category.name,
                    title = "SMS / message fraud analysis",
                    detail = previewOf(text),
                    score = result.score,
                    level = result.level.name,
                    source = "sms_analyzer"
                )
            )
        }
        result
    }

    suspend fun analyzeUrl(url: String): AnalysisResult = withContext(ioDispatcher) {
        val known = database.threatIntelDao().observeVerifiedDomains().first().toSet()
        val result = UrlAnalyzer.analyze(url, known)
        if (result.level >= RiskLevel.MEDIUM) {
            database.incidentDao().insert(
                IncidentEntity(
                    timestampMillis = System.currentTimeMillis(),
                    category = result.category.name,
                    title = "URL analysis: ${UrlAnalyzer.parse(url)?.host ?: "invalid"}",
                    detail = previewOf(url),
                    score = result.score,
                    level = result.level.name,
                    source = "url_analyzer"
                )
            )
        }
        result
    }

    /** Adds a confirmed-bad domain to the *local* verified blocklist. */
    suspend fun blockDomainLocally(domain: String) = withContext(ioDispatcher) {
        database.threatIntelDao().upsertDomains(
            listOf(
                ThreatDomainEntity(
                    domain = domain.lowercase().trim().trimEnd('.'),
                    category = "user_confirmed_local",
                    verified = true,
                    source = "local_blocklist",
                    updatedAtMillis = System.currentTimeMillis()
                )
            )
        )
    }

    suspend fun scanApps(onProgress: (done: Int, total: Int) -> Unit = { _, _ -> }): List<AppRiskEngine.Report> = withContext(ioDispatcher) {
        val knownBad = database.threatIntelDao().observeVerifiedPackages().first().toSet()
        val reports = scanner.scanInstalledApps(onProgress)
            .map { AppRiskEngine.analyze(it, knownBad) }
            .sortedByDescending { it.score }

        // Feed the real-time overlay guard with the current flagged set.
        scanner.saveFlaggedPackages(
            reports.filter { it.level >= RiskLevel.HIGH }.map { it.app.packageName }.toSet()
        )

        // Record every HIGH/CRITICAL app once per scan as an incident.
        reports.filter { it.level >= RiskLevel.HIGH }.forEach { report ->
            database.incidentDao().insert(
                IncidentEntity(
                    timestampMillis = System.currentTimeMillis(),
                    category = if (report.impersonatesBankingBrand) "BANKING_PHISHING" else "MALICIOUS_APP",
                    title = "Risky app: ${report.app.label}",
                    detail = report.signals.joinToString("; ") { it.key }.take(160),
                    score = report.score,
                    level = report.level.name,
                    source = "app_scanner",
                    packageName = report.app.packageName
                )
            )
        }
        reports
    }

    /** Re-check after guided remediation. Only now may UI say "resolved". */
    suspend fun verifyIncidentResolved(incident: IncidentEntity): Boolean =
        withContext(ioDispatcher) {
            val pkg = incident.packageName ?: return@withContext false
            val stillInstalled = scanner.scanInstalledApps().any { it.packageName == pkg }
            val verified = DefenseEngine.verifyAppRemoved(pkg, scanner.scanInstalledApps().map { it.packageName }.toSet())
            if (verified && !stillInstalled) {
                database.incidentDao().update(
                    incident.copy(status = IncidentStatus.VERIFIED_RESOLVED.name)
                )
                true
            } else {
                false
            }
        }

    suspend fun markGuided(incident: IncidentEntity) = withContext(ioDispatcher) {
        database.incidentDao().update(incident.copy(status = IncidentStatus.ACTION_GUIDED.name))
    }

    suspend fun markFalsePositive(incident: IncidentEntity) = withContext(ioDispatcher) {
        database.incidentDao().update(incident.copy(status = IncidentStatus.FALSE_POSITIVE.name))
    }

    /** Privacy control: wipe all locally stored incidents and intel overrides. */
    suspend fun deleteAllLocalData() = withContext(ioDispatcher) {
        database.incidentDao().deleteAll()
        database.threatIntelDao().deleteAllDomains()
        database.threatIntelDao().deleteAllPackages()
    }

    /** Optional feed sync. No-op (offline-first) until BASE_URL is configured. */
    suspend fun syncThreatIntel(apiKey: String? = null): Boolean = withContext(ioDispatcher) {
        val api = ThreatIntelClient.create() ?: return@withContext false
        try {
            val response = api.threatIntel(apiKey)
            // Only verified entries are stored as verified - the server is
            // authoritative, but a compromised feed must not be able to
            // silently flag arbitrary domains: unverified stays unverified.
            database.threatIntelDao().upsertDomains(
                response.domains.map { remote ->
                    ThreatDomainEntity(
                        domain = remote.domain.lowercase().trim(),
                        category = remote.category,
                        verified = remote.verified,
                        source = remote.source,
                        updatedAtMillis = System.currentTimeMillis()
                    )
                }
            )
            database.threatIntelDao().upsertPackages(
                response.packages.map { remote ->
                    ThreatPackageEntity(
                        packageName = remote.packageName,
                        verified = remote.verified,
                        source = remote.source,
                        updatedAtMillis = System.currentTimeMillis()
                    )
                }
            )
            true
        } catch (e: Exception) {
            false
        }
    }

    suspend fun posture() = withContext(ioDispatcher) { scanner.devicePosture() }

    /** Wi-Fi / gateway / DNS / ARP snapshot assessed by the pure engine. */
    suspend fun networkReport() = withContext(ioDispatcher) { scanner.assessNetwork() }

    /** Official banking app(s) integrity verdicts (package + fingerprint + installer). */
    suspend fun officialIntegrity() = withContext(ioDispatcher) {
        com.becetti.mobileguard.core.engine.IntegrityChecker.assessAll(scanner.officialAppsFacts())
    }

    /** Known remote-access tools installed/running on the device. */
    suspend fun remoteAccess() = withContext(ioDispatcher) { scanner.remoteAccessReport() }

    suspend fun usageAccessGranted() = withContext(ioDispatcher) { scanner.usageAccessGranted() }

    /** Foreground package via UsageStats (null when Usage Access is off). */
    suspend fun foregroundViaUsageStats() =
        withContext(ioDispatcher) { scanner.foregroundPackageViaUsageStats() }

    /**
     * Records one Notification Guard alert. Only the link HOST is stored —
     * notification title/text are never persisted (they may contain OTPs).
     */
    suspend fun logNotificationAlert(host: String, score: Int, level: RiskLevel, sourcePackage: String?) =
        withContext(ioDispatcher) {
            database.incidentDao().insert(
                IncidentEntity(
                    timestampMillis = System.currentTimeMillis(),
                    category = "PHISHING",
                    title = "Notification Guard: risky link in notification",
                    detail = host.take(160),
                    score = score,
                    level = level.name,
                    source = "notification_guard",
                    packageName = sourcePackage
                )
            )
        }

    /**
     * Records one VPN-firewall block decision as a local incident.
     * Only the blocked host/IP and owning app are stored — never payloads.
     */
    suspend fun logFirewallBlock(event: BlockEvent) = withContext(ioDispatcher) {
        val (category, title, score) = when (event.kind) {
            BlockKind.DNS_DOMAIN -> Triple("PHISHING", "Firewall blocked malicious domain", 85)
            BlockKind.DESTINATION_IP -> Triple("NETWORK", "Firewall blocked destination IP", 70)
            BlockKind.APP_BLOCKED -> Triple("NETWORK", "Firewall blocked app internet access", 50)
        }
        val detail = buildList {
            event.host?.let { add(it) }
            event.packageName?.let { add("app: $it") }
            event.destinationPort?.let { add("port $it") }
        }.joinToString(" · ")
        database.incidentDao().insert(
            IncidentEntity(
                timestampMillis = event.atMillis,
                category = category,
                title = title,
                detail = detail.take(160),
                score = score,
                level = RiskLevel.forScore(score).name,
                source = "vpn_firewall",
                packageName = event.packageName
            )
        )
    }

    /**
     * Records one Link Guard alert (dangerous link seen on screen in a
     * monitored chat app). The URL itself is never stored — only its host.
     */
    suspend fun logLinkAlert(host: String, score: Int, level: RiskLevel, contextPackage: String?) =
        withContext(ioDispatcher) {
            database.incidentDao().insert(
                IncidentEntity(
                    timestampMillis = System.currentTimeMillis(),
                    category = "PHISHING",
                    title = "Link Guard: risky link blocked on screen",
                    detail = host.take(160),
                    score = score,
                    level = level.name,
                    source = "link_guard",
                    packageName = contextPackage
                )
            )
        }

    private fun previewOf(text: String): String {
        // Redact long digit runs (card/phone-shaped) before local storage.
        val redacted = text.replace(Regex("\\d{6,}"), "[•••]")
        return redacted.take(80)
    }
}
