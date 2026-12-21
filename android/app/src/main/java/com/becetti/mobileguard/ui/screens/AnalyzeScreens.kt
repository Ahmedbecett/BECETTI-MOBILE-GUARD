package com.becetti.mobileguard.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.becetti.mobileguard.core.engine.UrlAnalyzer
import com.becetti.mobileguard.core.model.AnalysisResult
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.ui.GuardViewModel
import com.becetti.mobileguard.ui.UiLanguage
import com.becetti.mobileguard.ui.UiStrings
import com.becetti.mobileguard.ui.components.GuardCard
import com.becetti.mobileguard.ui.components.GuardGradientButton
import com.becetti.mobileguard.ui.components.GuardIntents
import com.becetti.mobileguard.ui.components.ScoreBar
import com.becetti.mobileguard.ui.components.SectionTitle
import com.becetti.mobileguard.ui.components.ShieldBadge
import com.becetti.mobileguard.ui.components.ShieldBadgeMode
import com.becetti.mobileguard.ui.components.ShieldHeader
import com.becetti.mobileguard.ui.components.SignalList
import com.becetti.mobileguard.ui.components.riskColor

private const val SAMPLE_SCAM_SMS =
    "ALERTE Poste: votre carte Edahabia est bloquée. Connectez-vous immédiatement sur http://algerieposte-dz.top/verify pour debloquer sinon suspension définitive. Ne partagez ce message avec personne."

@Composable
fun AnalyzeScreen(
    strings: UiStrings,
    language: UiLanguage,
    viewModel: GuardViewModel,
    initialTab: String,
    onEmergency: () -> Unit
) {
    var tab by remember { mutableStateOf(if (initialTab == "url") 1 else 0) }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        ShieldHeader(strings)
        Text(strings.analyzeTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)

        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(
                onClick = { tab = 0 },
                modifier = Modifier.weight(1f),
                colors = androidx.compose.material3.ButtonDefaults.outlinedButtonColors(
                    containerColor = if (tab == 0) MaterialTheme.colorScheme.primary.copy(alpha = 0.15f) else Color.Transparent
                )
            ) { Text("💬 ${strings.smsTab}") }
            OutlinedButton(
                onClick = { tab = 1 },
                modifier = Modifier.weight(1f),
                colors = androidx.compose.material3.ButtonDefaults.outlinedButtonColors(
                    containerColor = if (tab == 1) MaterialTheme.colorScheme.primary.copy(alpha = 0.15f) else Color.Transparent
                )
            ) { Text("🔗 ${strings.urlTab}") }
        }

        if (tab == 0) {
            SmsAnalyzerPane(strings, language, viewModel, onEmergency)
        } else {
            UrlAnalyzerPane(strings, language, viewModel, onEmergency)
        }
        Spacer(Modifier.height(20.dp))
    }
}

@Composable
private fun SmsAnalyzerPane(
    strings: UiStrings,
    language: UiLanguage,
    viewModel: GuardViewModel,
    onEmergency: () -> Unit
) {
    val context = LocalContext.current
    var text by remember { mutableStateOf("") }
    val result by viewModel.smsResult.collectAsStateWithLifecycle()
    val analyzing by viewModel.isAnalyzing.collectAsStateWithLifecycle()

    GuardCard {
        Text(strings.smsTab, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(4.dp))
        Text(strings.smsHint, style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = text,
            onValueChange = { text = it },
            placeholder = { Text(strings.smsHint) },
            modifier = Modifier.fillMaxWidth().height(130.dp)
        )
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = { text = SAMPLE_SCAM_SMS }, modifier = Modifier.weight(1f)) {
                Text(strings.sampleSms)
            }
            OutlinedButton(onClick = { text = "" }, modifier = Modifier.weight(1f)) {
                Text(strings.clearText)
            }
        }
        Spacer(Modifier.height(12.dp))
        if (analyzing) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                CircularProgressIndicator(modifier = Modifier.size(22.dp))
                Text(strings.checkingButton)
            }
        } else {
            GuardGradientButton(
                text = "🔍 ${strings.analyzeButton}",
                onClick = { viewModel.analyzeSms(text) }
            )
        }
        Text(
            strings.manualOnlyNote,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 10.dp)
        )
    }

    result?.let { res ->
        VerdictHero(strings, res, dangerous = res.level >= RiskLevel.HIGH)
        ResultCard(strings, language, res, viewModel, onEmergency = onEmergency)
    }
}

@Composable
private fun UrlAnalyzerPane(
    strings: UiStrings,
    language: UiLanguage,
    viewModel: GuardViewModel,
    onEmergency: () -> Unit
) {
    val context = LocalContext.current
    var url by remember { mutableStateOf("") }
    val result by viewModel.urlResult.collectAsStateWithLifecycle()
    val analyzing by viewModel.isAnalyzing.collectAsStateWithLifecycle()

    GuardCard {
        Text(strings.urlTab, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(4.dp))
        Text(strings.urlHint, style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = url,
            onValueChange = { url = it },
            placeholder = { Text(strings.urlHint) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(12.dp))
        if (analyzing) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                CircularProgressIndicator(modifier = Modifier.size(22.dp))
                Text(strings.checkingButton)
            }
        } else {
            GuardGradientButton(
                text = "🔍 ${strings.analyzeButton}",
                onClick = { viewModel.analyzeUrl(url) }
            )
        }
    }

    result?.let { res ->
        VerdictHero(strings, res, dangerous = res.level >= RiskLevel.HIGH)
        ResultCard(strings, language, res, viewModel, onEmergency = onEmergency)
    }
}

/** Glowing shield verdict (reference screens 4/5): cross/X for threats, check for safe. */
@Composable
private fun VerdictHero(strings: UiStrings, result: AnalysisResult, dangerous: Boolean) {
    val color = riskColor(result.level)
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)
    ) {
        Box(contentAlignment = Alignment.Center) {
            Canvas(modifier = Modifier.size(170.dp)) {
                drawCircle(
                    brush = Brush.radialGradient(listOf(color.copy(alpha = 0.30f), Color.Transparent)),
                    radius = size.minDimension / 2f
                )
            }
            ShieldBadge(
                modifier = Modifier.size(132.dp),
                mode = if (result.level >= RiskLevel.HIGH) ShieldBadgeMode.CROSS else ShieldBadgeMode.CHECK,
                shieldColor = if (dangerous) Color(0xFFE5484D) else Color(0xFF19B8FF),
                symbolColor = color
            )
        }
        Text(
            if (dangerous) strings.dangerousTitle else strings.notDangerousTitle,
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.ExtraBold,
            color = color,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
private fun ResultCard(
    strings: UiStrings,
    language: UiLanguage,
    result: AnalysisResult,
    viewModel: GuardViewModel,
    onEmergency: () -> Unit
) {
    val context = LocalContext.current
    GuardCard {
        Text(strings.resultRiskScore, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(8.dp))
        ScoreBar(result.score, result.level)
        Spacer(Modifier.height(10.dp))
        val recommendation = when (result.level) {
            RiskLevel.SAFE -> strings.recSafe
            RiskLevel.LOW -> strings.recLow
            RiskLevel.MEDIUM -> strings.recMedium
            RiskLevel.HIGH -> strings.recHigh
            RiskLevel.CRITICAL -> strings.recCritical
        }
        Text(recommendation, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)

        if (result.urls.isNotEmpty() && result.level >= RiskLevel.MEDIUM) {
            Spacer(Modifier.height(12.dp))
            Text(strings.detectedLinks, fontWeight = FontWeight.Bold)
            result.urls.forEach { url -> Text("• $url", style = MaterialTheme.typography.bodySmall) }
            val hosts = result.urls.mapNotNull { UrlAnalyzer.parse(it)?.host }.distinct()
            if (hosts.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                // Honest local blocklist action (reference "حظر الرابط" red button).
                GuardGradientButton(
                    text = "⛔ ${strings.blockLinkAction}",
                    onClick = { viewModel.blockDomainsLocally(hosts) },
                    colors = listOf(Color(0xFFC81E1E), Color(0xFFE5484D))
                )
            }
        }

        Spacer(Modifier.height(14.dp))
        SignalList(result, language, strings.noSignals, strings.whyTitle)

        Spacer(Modifier.height(14.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
            Button(onClick = onEmergency, modifier = Modifier.weight(1f)) {
                Text(strings.whatToDo)
            }
            OutlinedButton(
                onClick = {
                    val body = buildString {
                        appendLine("${strings.resultRiskScore}: ${result.score}/100 — ${result.level.name}")
                        appendLine(recommendation)
                        result.signals.forEach { appendLine("• ${it.key} (${it.weight})") }
                        result.urls.forEach { appendLine(it) }
                    }
                    GuardIntents.shareText(context, strings.saveReportAction, body)
                },
                modifier = Modifier.weight(1f)
            ) {
                Text(strings.saveReportAction)
            }
        }
        Spacer(Modifier.height(10.dp))
        Text(strings.analyzedLocallyNote, style = MaterialTheme.typography.bodySmall)
    }
}
