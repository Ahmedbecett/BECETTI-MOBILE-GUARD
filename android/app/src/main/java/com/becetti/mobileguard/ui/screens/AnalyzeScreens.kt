package com.becetti.mobileguard.ui.screens

import androidx.lifecycle.compose.collectAsStateWithLifecycle

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.becetti.mobileguard.core.engine.UrlAnalyzer
import com.becetti.mobileguard.core.model.AnalysisResult
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.ui.GuardViewModel
import com.becetti.mobileguard.ui.UiLanguage
import com.becetti.mobileguard.ui.UiStrings
import com.becetti.mobileguard.ui.components.GuardCard
import com.becetti.mobileguard.ui.components.ScoreBar
import com.becetti.mobileguard.ui.components.SignalList

private const val SAMPLE_SCAM_SMS =
    "ALGERIE POSTE: Votre carte EDAHABIA sera bloquee dans 24 heures. " +
        "Confirmez votre code OTP ici : http://baridimob-verify.xyz/login"

@Composable
fun AnalyzeScreen(
    strings: UiStrings,
    language: UiLanguage,
    viewModel: GuardViewModel,
    initialTab: String
) {
    var tab by remember(initialTab) { mutableStateOf(initialTab) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(strings.analyzeTitle, style = androidx.compose.material3.MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = { tab = "sms" }, modifier = Modifier.weight(1f)) { Text(strings.smsTab) }
            OutlinedButton(onClick = { tab = "url" }, modifier = Modifier.weight(1f)) { Text(strings.urlTab) }
        }

        if (tab == "url") {
            UrlAnalyzerPane(strings, language, viewModel)
        } else {
            SmsAnalyzerPane(strings, language, viewModel)
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun SmsAnalyzerPane(strings: UiStrings, language: UiLanguage, viewModel: GuardViewModel) {
    var input by remember { mutableStateOf("") }
    val result by viewModel.smsResult.collectAsStateWithLifecycle()
    val analyzing by viewModel.isAnalyzing.collectAsStateWithLifecycle()

    GuardCard {
        Text(strings.smsHint, style = androidx.compose.material3.MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            modifier = Modifier.fillMaxWidth().height(140.dp),
            label = { Text(strings.smsTab) }
        )
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = { input = SAMPLE_SCAM_SMS }) { Text(strings.sampleSms) }
            Button(
                onClick = { viewModel.analyzeSms(input) },
                enabled = !analyzing && input.isNotBlank(),
                modifier = Modifier.weight(1f)
            ) {
                Text(if (analyzing) strings.checkingButton else strings.analyzeButton)
            }
        }
    }

    result?.let { snapshot ->
        ResultCard(strings, language, snapshot, onBlockDomains = { hosts ->
            viewModel.blockDomainsLocally(hosts)
        })
    }
}

@Composable
private fun UrlAnalyzerPane(strings: UiStrings, language: UiLanguage, viewModel: GuardViewModel) {
    var input by remember { mutableStateOf("") }
    val result by viewModel.urlResult.collectAsStateWithLifecycle()
    val analyzing by viewModel.isAnalyzing.collectAsStateWithLifecycle()

    GuardCard {
        Text(strings.urlHint, style = androidx.compose.material3.MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text(strings.urlTab) },
            singleLine = false
        )
        Spacer(Modifier.height(8.dp))
        Button(
            onClick = { viewModel.analyzeUrl(input) },
            enabled = !analyzing && input.isNotBlank(),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (analyzing) strings.checkingButton else strings.analyzeButton)
        }
    }

    result?.let { snapshot ->
        ResultCard(strings, language, snapshot, onBlockDomains = { hosts ->
            viewModel.blockDomainsLocally(hosts)
        })
    }
}

@Composable
private fun ResultCard(
    strings: UiStrings,
    language: UiLanguage,
    result: AnalysisResult,
    onBlockDomains: (List<String>) -> Unit
) {
    GuardCard {
        Text(strings.resultRiskScore, style = androidx.compose.material3.MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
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
        Text(recommendation, style = androidx.compose.material3.MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)

        Spacer(Modifier.height(8.dp))
        SignalList(result, language, strings.noSignals, strings.whyTitle)

        if (result.urls.isNotEmpty() && result.level >= RiskLevel.MEDIUM) {
            Spacer(Modifier.height(12.dp))
            Text(strings.detectedLinks, fontWeight = FontWeight.Bold)
            result.urls.forEach { url -> Text("• $url", style = androidx.compose.material3.MaterialTheme.typography.bodySmall) }
            val hosts = result.urls.mapNotNull { UrlAnalyzer.parse(it)?.host }.distinct()
            if (hosts.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                OutlinedButton(onClick = { onBlockDomains(hosts) }, modifier = Modifier.fillMaxWidth()) {
                    Text(strings.blockLinksLocally)
                }
            }
        }

        Spacer(Modifier.height(10.dp))
        Text(strings.analyzedLocallyNote, style = androidx.compose.material3.MaterialTheme.typography.bodySmall)
    }
}
