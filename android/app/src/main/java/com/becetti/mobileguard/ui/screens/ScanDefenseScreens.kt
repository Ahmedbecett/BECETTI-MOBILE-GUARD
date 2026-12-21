package com.becetti.mobileguard.ui.screens

import androidx.compose.runtime.getValue

import androidx.lifecycle.compose.collectAsStateWithLifecycle

import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.becetti.mobileguard.core.model.IncidentStatus
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.data.local.IncidentEntity
import com.becetti.mobileguard.ui.GuardViewModel
import com.becetti.mobileguard.ui.UiLanguage
import com.becetti.mobileguard.ui.UiStrings
import com.becetti.mobileguard.ui.components.GuardCard
import com.becetti.mobileguard.ui.components.GuardIntents
import com.becetti.mobileguard.ui.components.RiskChip
import com.becetti.mobileguard.ui.components.SectionTitle
import com.becetti.mobileguard.ui.signalLabel

@Composable
fun AppScannerScreen(strings: UiStrings, language: UiLanguage, viewModel: GuardViewModel) {
    val reports by viewModel.appReports.collectAsStateWithLifecycle()
    val scanning by viewModel.isScanning.collectAsStateWithLifecycle()
    val risky = reports.filter { it.level >= RiskLevel.MEDIUM }

    Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(strings.scanTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
        Text(strings.scanBody, style = MaterialTheme.typography.bodyMedium)
        Button(
            onClick = { viewModel.scanApps() },
            enabled = !scanning,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (scanning) strings.scanningButton else strings.startScanButton)
        }
        val hasScanned by viewModel.hasScanned.collectAsStateWithLifecycle()
        if (hasScanned) {
            Text("${reports.size} ${strings.appsScanned}", fontWeight = FontWeight.Bold)
            SectionTitle(strings.riskyAppsTitle)
            if (risky.isEmpty()) {
                Text(strings.noRiskyApps, style = MaterialTheme.typography.bodyMedium)
            }
            risky.take(30).forEach { report ->
                AppReportCard(strings, language, report.score, report.level, report.app.label, report.app.packageName,
                    report.signals.map { signalLabel(language, it.key) })
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
fun PermissionAuditorScreen(strings: UiStrings, language: UiLanguage, viewModel: GuardViewModel) {
    val reports by viewModel.appReports.collectAsStateWithLifecycle()
    val hasScanned by viewModel.hasScanned.collectAsStateWithLifecycle()
    val scanning by viewModel.isScanning.collectAsStateWithLifecycle()
    val permissionReports = reports.filter { report ->
        report.signals.any { it.key.startsWith("perm_") || it.key.startsWith("app_") }
    }

    Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(strings.permissionsTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
        Text(strings.permissionsBody, style = MaterialTheme.typography.bodyMedium)
        Button(onClick = { viewModel.scanApps() }, enabled = !scanning, modifier = Modifier.fillMaxWidth()) {
            Text(if (scanning) strings.scanningButton else strings.startScanButton)
        }
        if (hasScanned) {
            permissionReports.take(30).forEach { report ->
                AppReportCard(strings, language, report.score, report.level, report.app.label, report.app.packageName,
                    report.signals.map { signalLabel(language, it.key) })
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun AppReportCard(
    strings: UiStrings,
    language: UiLanguage,
    score: Int,
    level: RiskLevel,
    label: String,
    packageName: String,
    signalTexts: List<String>
) {
    val context = LocalContext.current
    GuardCard {
        Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text(label, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodyLarge)
            RiskChip(level)
        }
        Text(packageName, style = MaterialTheme.typography.bodySmall)
        Text("$score / 100", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
        signalTexts.take(6).forEach { text ->
            Text("• $text", style = MaterialTheme.typography.bodySmall)
        }
        if (level >= RiskLevel.MEDIUM) {
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(
                    onClick = {
                        GuardIntents.openAppDetails(context, packageName)
                    },
                    modifier = Modifier.weight(1f)
                ) { Text(strings.openAppSettings) }
                OutlinedButton(
                    onClick = { GuardIntents.openUninstall(context, packageName) },
                    modifier = Modifier.weight(1f)
                ) { Text(strings.uninstallApp) }
            }
        }
    }
}

@Composable
fun DefenseCenterScreen(strings: UiStrings, language: UiLanguage, viewModel: GuardViewModel) {
    val context = LocalContext.current
    val incidents by viewModel.incidents.collectAsStateWithLifecycle()
    val posture by viewModel.posture.collectAsStateWithLifecycle()
    val openIncidents = incidents.filter {
        it.status == IncidentStatus.DETECTED.name || it.status == IncidentStatus.ACTION_GUIDED.name
    }

    Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(strings.defenseTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
        Text(strings.defenseBody, style = MaterialTheme.typography.bodyMedium)

        GuardCard {
            SectionTitle(strings.postureTitle)
            val postureSnapshot = posture
            if (postureSnapshot == null) {
                Text("…", style = MaterialTheme.typography.bodyMedium)
            } else {
                Text(if (postureSnapshot.screenLockSet) strings.screenLockOn else strings.screenLockOff,
                    style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                Text(if (postureSnapshot.adbEnabled) strings.adbOn else strings.adbOff, style = MaterialTheme.typography.bodyMedium)
                Text("${strings.accessibilityCount}: ${postureSnapshot.accessibilityPackages.size}", style = MaterialTheme.typography.bodyMedium)
                Text("${strings.deviceAdminCount}: ${postureSnapshot.deviceAdminPackages.size}", style = MaterialTheme.typography.bodyMedium)
                Text("${strings.notificationListenerCount}: ${postureSnapshot.notificationListenerPackages.size}", style = MaterialTheme.typography.bodyMedium)
                Text("${strings.overlayAppsMsg}: ${postureSnapshot.overlayCapablePackages.size}", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                Text(
                    if (postureSnapshot.possiblyRooted) strings.rootedSuspectedMsg else strings.rootedClearMsg,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = if (postureSnapshot.possiblyRooted) com.becetti.mobileguard.ui.components.riskColor(RiskLevel.HIGH)
                    else com.becetti.mobileguard.ui.components.riskColor(RiskLevel.SAFE)
                )
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(onClick = { GuardIntents.openAccessibilitySettings(context) }, modifier = Modifier.weight(1f)) {
                    Text(strings.accessibilityCount)
                }
                OutlinedButton(onClick = { GuardIntents.openSecuritySettings(context) }, modifier = Modifier.weight(1f)) {
                    Text(strings.deviceAdminCount)
                }
            }
        }

        val guardEnabled = posture?.accessibilityPackages?.contains("com.becetti.mobileguard") == true
        val notifLauncher = rememberLauncherForActivityResult(
            ActivityResultContracts.RequestPermission()
        ) { _ -> GuardIntents.openAccessibilitySettings(context) }
        GuardCard {
            SectionTitle(strings.realtimeGuardTitle)
            Text(strings.realtimeGuardBody, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(8.dp))
            Text(
                if (guardEnabled) strings.guardEnabledMsg else strings.guardDisabledMsg,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Bold,
                color = if (guardEnabled) com.becetti.mobileguard.ui.components.riskColor(RiskLevel.SAFE)
                else com.becetti.mobileguard.ui.components.riskColor(RiskLevel.MEDIUM)
            )
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        ContextCompat.checkSelfPermission(
                            context, android.Manifest.permission.POST_NOTIFICATIONS
                        ) != PackageManager.PERMISSION_GRANTED
                    ) {
                        notifLauncher.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                    } else {
                        GuardIntents.openAccessibilitySettings(context)
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text(strings.enableRealtimeGuard) }
        }

        if (openIncidents.isEmpty()) {
            Text(strings.noIncidents, style = MaterialTheme.typography.bodyMedium)
        }
        openIncidents.forEach { incident ->
            IncidentCard(strings, language, incident, viewModel)
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun IncidentCard(strings: UiStrings, language: UiLanguage, incident: IncidentEntity, viewModel: GuardViewModel) {
    val context = LocalContext.current
    val feedbackMap by viewModel.verificationFeedback.collectAsStateWithLifecycle()
    val feedback = feedbackMap[incident.id]
    val level = runCatching { RiskLevel.valueOf(incident.level) }.getOrDefault(RiskLevel.SAFE)

    GuardCard {
        Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text(incident.title, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodyLarge)
            RiskChip(level)
        }
        if (incident.detail.isNotBlank()) {
            Text(incident.detail, style = MaterialTheme.typography.bodySmall)
        }
        Text("${incident.score} / 100 • ${incident.category} • ${incident.source}", style = MaterialTheme.typography.bodySmall)
        Spacer(Modifier.height(8.dp))

        val pkg = incident.packageName
        if (pkg != null) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(
                    onClick = {
                        viewModel.markGuided(incident)
                        GuardIntents.openAppDetails(context, pkg)
                    },
                    modifier = Modifier.weight(1f)
                ) { Text(strings.openAppSettings) }
                OutlinedButton(
                    onClick = {
                        viewModel.markGuided(incident)
                        GuardIntents.openUninstall(context, pkg)
                    },
                    modifier = Modifier.weight(1f)
                ) { Text(strings.uninstallApp) }
            }
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = { viewModel.verifyIncident(incident) },
                modifier = Modifier.fillMaxWidth()
            ) { Text(strings.verifyButton) }
        }

        if (feedback != null) {
            Spacer(Modifier.height(8.dp))
            Text(
                if (feedback) strings.verifiedMsg else strings.notVerifiedMsg,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = if (feedback) com.becetti.mobileguard.ui.components.riskColor(RiskLevel.SAFE)
                else com.becetti.mobileguard.ui.components.riskColor(RiskLevel.MEDIUM)
            )
        }

        Spacer(Modifier.height(8.dp))
        OutlinedButton(onClick = { viewModel.markFalsePositive(incident) }, modifier = Modifier.fillMaxWidth()) {
            Text(strings.falsePositiveButton)
        }
    }
}

@Composable
fun ReportsScreen(strings: UiStrings, viewModel: GuardViewModel) {
    val incidents by viewModel.incidents.collectAsStateWithLifecycle()
    Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(strings.reportsTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
        if (incidents.isEmpty()) {
            Text(strings.noIncidents, style = MaterialTheme.typography.bodyMedium)
        }
        incidents.forEach { incident ->
            val level = runCatching { RiskLevel.valueOf(incident.level) }.getOrDefault(RiskLevel.SAFE)
            GuardCard {
                Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                    Text(incident.title, fontWeight = FontWeight.Bold)
                    RiskChip(level)
                }
                Text("${incident.score}/100 • ${incident.level} • ${incident.status}", style = MaterialTheme.typography.bodySmall)
                if (incident.detail.isNotBlank()) Text(incident.detail, style = MaterialTheme.typography.bodySmall)
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}
