package com.becetti.mobileguard.ui

import android.content.Context
import android.content.Intent
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.becetti.mobileguard.core.engine.AppRiskEngine
import com.becetti.mobileguard.core.engine.AssistantEngine
import com.becetti.mobileguard.core.engine.DefenseEngine
import com.becetti.mobileguard.core.engine.IntegrityChecker
import com.becetti.mobileguard.core.engine.NetworkInspector
import com.becetti.mobileguard.core.engine.OfficialRegistry
import com.becetti.mobileguard.core.engine.RemoteAccessDetector
import com.becetti.mobileguard.core.model.AnalysisResult
import com.becetti.mobileguard.core.model.IncidentStatus
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.data.device.DevicePosture
import com.becetti.mobileguard.data.local.IncidentEntity
import com.becetti.mobileguard.data.repository.GuardRepository
import com.becetti.mobileguard.service.vpn.BlockEvent
import com.becetti.mobileguard.service.vpn.FirewallController
import com.becetti.mobileguard.service.vpn.FirewallStats
import com.becetti.mobileguard.ui.theme.ThemeMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

data class EmergencyAssessment(
    val scope: DefenseEngine.EmergencyScope,
    val reports: List<AppRiskEngine.Report>,
    val posture: DevicePosture?
)

/** One chat row. Assistant rows carry a [com.becetti.mobileguard.core.engine.AssistantEngine.Topic]
 *  (localised by the UI) and optionally the real engine result. */
data class AssistantMessage(
    val fromUser: Boolean,
    val text: String,
    val topic: AssistantEngine.Topic? = null,
    val result: AnalysisResult? = null
)

class GuardViewModel(
    private val repository: GuardRepository,
    private val firewall: FirewallController,
    appContext: Context
) : ViewModel() {

    private val appContext: Context = appContext.applicationContext

    val incidents: StateFlow<List<IncidentEntity>> = repository.incidents
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val localBlocklist: StateFlow<List<String>> = repository.verifiedDomains
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val themeMode = MutableStateFlow(ThemeMode.SYSTEM)

    val smsResult = MutableStateFlow<AnalysisResult?>(null)
    val urlResult = MutableStateFlow<AnalysisResult?>(null)
    val isAnalyzing = MutableStateFlow(false)

    val appReports = MutableStateFlow<List<AppRiskEngine.Report>>(emptyList())
    val isScanning = MutableStateFlow(false)
    val hasScanned = MutableStateFlow(false)
    /** Real scan progress 0f..1f driven by the device scanner callbacks. */
    val scanProgress = MutableStateFlow(0f)
    private var scanJob: Job? = null

    val assistantMessages = MutableStateFlow<List<AssistantMessage>>(emptyList())
    val isAssistantThinking = MutableStateFlow(false)

    val posture = MutableStateFlow<DevicePosture?>(null)
    val emergency = MutableStateFlow<EmergencyAssessment?>(null)
    val isAssessing = MutableStateFlow(false)

    /** Per-incident verification feedback shown in the Defense Center. */
    val verificationFeedback = MutableStateFlow<Map<Long, Boolean>>(emptyMap())

    // ---- Local VPN firewall + network inspector state ----

    val firewallStats: StateFlow<FirewallStats> = firewall.stats

    val recentBlocks: StateFlow<List<BlockEvent>> = firewall.recentBlocks

    val networkReport = MutableStateFlow<NetworkInspector.NetworkReport?>(null)
    val isNetworkRefreshing = MutableStateFlow(false)

    /** Packages the user chose to cut off from the internet (persisted). */
    val blockedAppPackages = MutableStateFlow<Set<String>>(emptySet())

    // ---- OTP Guard / integrity / transaction shield state ----

    /** Sideloaded apps holding SMS/accessibility/notification powers. */
    val watchdogApps = MutableStateFlow<List<AppRiskEngine.Report>>(emptyList())

    /** Official banking app integrity verdicts. */
    val integrityReports = MutableStateFlow<List<IntegrityChecker.AppReport>>(emptyList())

    /** Remote-control apps present on the device. */
    val remoteReport = MutableStateFlow<RemoteAccessDetector.Report?>(null)

    val usageAccessGranted = MutableStateFlow(false)

    /** true/false when known via UsageStats; null = unknown (no access). */
    val bankingForeground = MutableStateFlow<Boolean?>(null)

    val feedMessage = MutableStateFlow<String?>(null)

    init {
        // Restore the persisted per-app internet blocklist into the firewall.
        val saved = appContext.getSharedPreferences(FIREWALL_PREFS, Context.MODE_PRIVATE)
            .getStringSet(KEY_BLOCKED_APPS, emptySet())?.toSet() ?: emptySet()
        blockedAppPackages.value = saved
        firewall.setBlockedPackages(saved)

        viewModelScope.launch { posture.value = repository.posture() }
        refreshNetworkReport()
        refreshDeviceGuard()
    }

    /** Refreshes integrity + remote-access + transaction-shield state. */
    fun refreshDeviceGuard() {
        viewModelScope.launch {
            integrityReports.value = repository.officialIntegrity()
            remoteReport.value = repository.remoteAccess()
            val granted = repository.usageAccessGranted()
            usageAccessGranted.value = granted
            bankingForeground.value = if (granted) {
                val fg = repository.foregroundViaUsageStats()
                fg?.let { OfficialRegistry.OFFICIAL_PACKAGES.containsKey(it) }
            } else {
                null
            }
            posture.value = repository.posture()
        }
    }

    /** Localised text for the firewall's persistent notification. */
    fun setFirewallNotificationStrings(title: String, text: String) {
        firewall.notificationTitle = title
        firewall.notificationText = text
    }

    /** Consent intent the UI must launch, or null when already granted. */
    fun firewallPrepareIntent(): Intent? = firewall.prepareIntent()

    fun hasFirewallPermission(): Boolean = firewall.hasPermission()

    /** Start the firewall. The UI must have handled consent beforehand. */
    fun startFirewall() {
        firewall.start()
    }

    fun stopFirewall() {
        firewall.stop()
    }

    fun refreshNetworkReport() {
        if (isNetworkRefreshing.value) return
        isNetworkRefreshing.value = true
        viewModelScope.launch {
            networkReport.value = repository.networkReport()
            posture.value = repository.posture()
            isNetworkRefreshing.value = false
        }
    }

    fun setAppInternetBlocked(packageName: String, blocked: Boolean) {
        val updated = blockedAppPackages.value.toMutableSet()
        if (blocked) updated.add(packageName) else updated.remove(packageName)
        blockedAppPackages.value = updated
        appContext.getSharedPreferences(FIREWALL_PREFS, Context.MODE_PRIVATE)
            .edit()
            .putStringSet(KEY_BLOCKED_APPS, updated)
            .apply()
        firewall.setBlockedPackages(updated)
    }

    fun analyzeSms(text: String) {
        if (text.isBlank()) return
        isAnalyzing.value = true
        viewModelScope.launch {
            smsResult.value = repository.analyzeMessage(text)
            isAnalyzing.value = false
        }
    }

    fun analyzeUrl(url: String) {
        if (url.isBlank()) return
        isAnalyzing.value = true
        viewModelScope.launch {
            urlResult.value = repository.analyzeUrl(url)
            isAnalyzing.value = false
        }
    }

    fun blockDomainsLocally(domains: List<String>) {
        viewModelScope.launch {
            domains.forEach { host -> repository.blockDomainLocally(host) }
        }
    }

    fun scanApps() {
        if (isScanning.value) return
        isScanning.value = true
        scanProgress.value = 0f
        scanJob = viewModelScope.launch {
            val reports = repository.scanApps { done, total ->
                scanProgress.value = if (total > 0) (done.toFloat() / total) * 0.75f else 0f
            }
            appReports.value = reports
            // OTP Watchdog: sideloaded apps with OTP-stealing powers.
            watchdogApps.value = reports.filter { report ->
                val app = report.app
                val sideloaded = !app.isSystemApp &&
                    app.installerPackage != null &&
                    app.installerPackage != "com.android.vending"
                val sensitive = app.hasAccessibilityService ||
                    app.isNotificationListener ||
                    "android.permission.READ_SMS" in app.permissions ||
                    "android.permission.RECEIVE_SMS" in app.permissions ||
                    "android.permission.BIND_ACCESSIBILITY_SERVICE" in app.permissions
                sideloaded && sensitive
            }
            hasScanned.value = true
            scanProgress.value = 0.85f
            posture.value = repository.posture()
            scanProgress.value = 1f
            isScanning.value = false
        }
    }

    fun cancelScan() {
        scanJob?.cancel()
        scanJob = null
        isScanning.value = false
        scanProgress.value = 0f
    }

    /** AI Security Assistant: routes through the real detection engines. */
    fun askAssistant(raw: String) {
        val text = raw.trim()
        if (text.isBlank()) return
        assistantMessages.value = assistantMessages.value + AssistantMessage(fromUser = true, text = text)
        isAssistantThinking.value = true
        viewModelScope.launch {
            val answer = AssistantEngine.answer(text)
            val result = when (answer.topic) {
                AssistantEngine.Topic.MESSAGE_ANALYSIS -> repository.analyzeMessage(text)
                AssistantEngine.Topic.URL_ANALYSIS ->
                    answer.detectedUrl?.let { repository.analyzeUrl(it) } ?: answer.result
                else -> answer.result
            }
            assistantMessages.value = assistantMessages.value +
                AssistantMessage(fromUser = false, text = "", topic = answer.topic, result = result)
            isAssistantThinking.value = false
        }
    }

    fun clearAssistant() {
        assistantMessages.value = emptyList()
    }

    fun runEmergencyAssessment() {
        if (isAssessing.value) return
        isAssessing.value = true
        viewModelScope.launch {
            val reports = if (appReports.value.isEmpty()) repository.scanApps() else appReports.value
            appReports.value = reports
            hasScanned.value = true
            val postureNow = repository.posture()
            posture.value = postureNow
            val scope = DefenseEngine.classifyEmergency(
                appReports = reports,
                messageResults = listOfNotNull(smsResult.value, urlResult.value)
            )
            emergency.value = EmergencyAssessment(scope, reports, postureNow)
            isAssessing.value = false
        }
    }

    fun verifyIncident(incident: IncidentEntity) {
        viewModelScope.launch {
            val ok = repository.verifyIncidentResolved(incident)
            verificationFeedback.value = verificationFeedback.value + (incident.id to ok)
            if (ok) scanApps()
        }
    }

    fun markGuided(incident: IncidentEntity) {
        viewModelScope.launch { repository.markGuided(incident) }
    }

    fun markFalsePositive(incident: IncidentEntity) {
        viewModelScope.launch { repository.markFalsePositive(incident) }
    }

    fun deleteAllLocalData() {
        viewModelScope.launch {
            repository.deleteAllLocalData()
            smsResult.value = null
            urlResult.value = null
            appReports.value = emptyList()
            hasScanned.value = false
            emergency.value = null
            verificationFeedback.value = emptyMap()
        }
    }

    fun syncFeed() {
        viewModelScope.launch {
            feedMessage.value = if (repository.syncThreatIntel()) "OK" else "OFFLINE"
        }
    }

    fun openIncidentCount(list: List<IncidentEntity>): Int =
        list.count { it.status == IncidentStatus.DETECTED.name || it.status == IncidentStatus.ACTION_GUIDED.name }

    fun worstOpenLevel(list: List<IncidentEntity>): RiskLevel {
        val open = list.filter {
            it.status == IncidentStatus.DETECTED.name || it.status == IncidentStatus.ACTION_GUIDED.name
        }
        return open.maxOfOrNull { runCatching { RiskLevel.valueOf(it.level) }.getOrDefault(RiskLevel.SAFE) }
            ?: RiskLevel.SAFE
    }

    companion object {
        private const val FIREWALL_PREFS = "firewall_prefs"
        private const val KEY_BLOCKED_APPS = "blocked_app_packages"
    }

    class Factory(
        private val repository: GuardRepository,
        private val firewall: FirewallController,
        private val appContext: Context
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            require(modelClass.isAssignableFrom(GuardViewModel::class.java))
            return GuardViewModel(repository, firewall, appContext) as T
        }
    }
}
