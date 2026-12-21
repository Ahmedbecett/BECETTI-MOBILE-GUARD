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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.becetti.mobileguard.core.engine.DefenseEngine
import com.becetti.mobileguard.ui.GuardViewModel
import com.becetti.mobileguard.ui.UiStrings
import com.becetti.mobileguard.ui.components.GuardCard
import com.becetti.mobileguard.ui.components.ShieldHeader
import com.becetti.mobileguard.ui.components.GuardIntents
import com.becetti.mobileguard.ui.components.SectionTitle
import com.becetti.mobileguard.ui.theme.ThemeMode

@Composable
fun EmergencyScreen(strings: UiStrings, viewModel: GuardViewModel) {
    val context = LocalContext.current
    val assessment by viewModel.emergency.collectAsStateWithLifecycle()
    val assessing by viewModel.isAssessing.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        ShieldHeader(strings)
        Text(strings.emergencyTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
        Text(strings.emergencySubtitle, style = MaterialTheme.typography.bodyMedium)
        Button(
            onClick = { viewModel.runEmergencyAssessment() },
            enabled = !assessing,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(strings.runAssessment)
        }

        val currentAssessment = assessment
        if (currentAssessment != null) {
            val (scopeText, steps) = when (currentAssessment.scope) {
                DefenseEngine.EmergencyScope.APPLICATION_LEVEL ->
                    strings.scopeApp to strings.appLevelSteps
                DefenseEngine.EmergencyScope.ACCOUNT_COMPROMISE_RISK ->
                    strings.scopeAccount to strings.bankingRecoverySteps
                DefenseEngine.EmergencyScope.DEVICE_COMPROMISE_SUSPECTED ->
                    strings.scopeDevice to strings.deviceLevelSteps
            }
            GuardCard {
                Text(scopeText, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(10.dp))
                SectionTitle(strings.stepsTitle)
                Text(steps, style = MaterialTheme.typography.bodyMedium)
                if (currentAssessment.scope == DefenseEngine.EmergencyScope.ACCOUNT_COMPROMISE_RISK ||
                    currentAssessment.scope == DefenseEngine.EmergencyScope.DEVICE_COMPROMISE_SUSPECTED
                ) {
                    Spacer(Modifier.height(10.dp))
                    SectionTitle(strings.bankingRecoveryTitle)
                    Text(strings.bankingRecoverySteps, style = MaterialTheme.typography.bodyMedium)
                }
                Spacer(Modifier.height(12.dp))
                OutlinedButton(
                    onClick = {
                        val report = buildString {
                            appendLine("BECETTI MOBILE GUARD — Emergency incident report")
                            appendLine("Scope: ${currentAssessment.scope.name}")
                            appendLine("Timestamp: ${System.currentTimeMillis()}")
                            appendLine()
                            currentAssessment.reports.filter { it.level.ordinal >= 1 }.take(15).forEach { r ->
                                appendLine("- ${r.app.label} (${r.app.packageName}) score=${r.score} level=${r.level.name}")
                            }
                            val posture = currentAssessment.posture
                            if (posture != null) {
                                appendLine()
                                appendLine("Screen lock set: ${posture.screenLockSet}, ADB enabled: ${posture.adbEnabled}")
                                appendLine("Accessibility packages: ${posture.accessibilityPackages.joinToString()}")
                                appendLine("Device-admin packages: ${posture.deviceAdminPackages.joinToString()}")
                            }
                        }
                        GuardIntents.shareText(context, "BECETTI MOBILE GUARD incident report", report)
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text(strings.shareReport) }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
fun SettingsScreen(strings: UiStrings, viewModel: GuardViewModel) {
    var confirmDelete by remember { mutableStateOf(false) }
    val mode by viewModel.themeMode.collectAsStateWithLifecycle()
    val feedMessage by viewModel.feedMessage.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        ShieldHeader(strings)
        Text(strings.settingsTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)

        GuardCard {
            SectionTitle(strings.themeTitle)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                listOf(
                    ThemeMode.SYSTEM to strings.themeSystem,
                    ThemeMode.LIGHT to strings.themeLight,
                    ThemeMode.DARK to strings.themeDark
                ).forEach { (value, label) ->
                    OutlinedButton(
                        onClick = { viewModel.themeMode.value = value },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (mode == value) "✓ $label" else label)
                    }
                }
            }
        }

        GuardCard {
            SectionTitle(strings.languageTitle)
            Text(strings.languageBody, style = MaterialTheme.typography.bodyMedium)
        }

        GuardCard {
            SectionTitle(strings.privacyTitle)
            Text(strings.privacyBody, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(8.dp))
            Text(strings.privacyPolicyMsg, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
        }

        GuardCard {
            SectionTitle(strings.feedSync)
            Button(onClick = { viewModel.syncFeed() }, modifier = Modifier.fillMaxWidth()) {
                Text(strings.feedSync)
            }
            if (feedMessage != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    if (feedMessage == "OK") strings.feedSyncOk else strings.feedSyncOff,
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }

        GuardCard {
            SectionTitle(strings.deleteDataTitle)
            Text(strings.deleteDataBody, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(8.dp))
            Button(onClick = { confirmDelete = true }, modifier = Modifier.fillMaxWidth()) {
                Text(strings.deleteDataButton)
            }
        }
        Spacer(Modifier.height(24.dp))
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text(strings.deleteDataConfirmTitle) },
            text = { Text(strings.deleteDataConfirmBody) },
            confirmButton = {
                Button(onClick = {
                    viewModel.deleteAllLocalData()
                    confirmDelete = false
                }) { Text(strings.confirm) }
            },
            dismissButton = {
                OutlinedButton(onClick = { confirmDelete = false }) { Text(strings.cancel) }
            }
        )
    }
}
