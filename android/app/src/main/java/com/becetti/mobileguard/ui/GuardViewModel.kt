package com.becetti.mobileguard.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.becetti.mobileguard.core.engine.AppRiskEngine
import com.becetti.mobileguard.core.engine.AssistantEngine
import com.becetti.mobileguard.core.engine.DefenseEngine
import com.becetti.mobileguard.core.model.AnalysisResult
import com.becetti.mobileguard.core.model.IncidentStatus
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.data.device.DevicePosture
import com.becetti.mobileguard.data.local.IncidentEntity
import com.becetti.mobileguard.data.repository.GuardRepository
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
    private val repository: GuardRepository
) : ViewModel() {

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

    val feedMessage = MutableStateFlow<String?>(null)

    init {
        viewModelScope.launch { posture.value = repository.posture() }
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
            appReports.value = repository.scanApps { done, total ->
                scanProgress.value = if (total > 0) (done.toFloat() / total) * 0.75f else 0f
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

    class Factory(private val repository: GuardRepository) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            require(modelClass.isAssignableFrom(GuardViewModel::class.java))
            return GuardViewModel(repository) as T
        }
    }
}
