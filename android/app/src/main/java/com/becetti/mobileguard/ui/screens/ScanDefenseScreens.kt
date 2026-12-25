package com.becetti.mobileguard.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.becetti.mobileguard.core.engine.IntegrityChecker
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.data.local.IncidentEntity
import com.becetti.mobileguard.BuildConfig
import com.becetti.mobileguard.core.model.IncidentStatus
import com.becetti.mobileguard.ui.GuardViewModel
import com.becetti.mobileguard.ui.UiLanguage
import com.becetti.mobileguard.ui.UiStrings
import com.becetti.mobileguard.ui.components.GuardCard
import com.becetti.mobileguard.ui.components.GuardGradientButton
import com.becetti.mobileguard.ui.components.GuardIntents
import com.becetti.mobileguard.ui.components.RiskChip
import com.becetti.mobileguard.ui.components.SectionTitle
import com.becetti.mobileguard.ui.components.ShieldBadge
import com.becetti.mobileguard.ui.components.ShieldBadgeMode
import com.becetti.mobileguard.ui.components.ShieldHeader
import com.becetti.mobileguard.ui.components.riskColor
import com.becetti.mobileguard.ui.signalLabel

// ---------------------------------------------------------------------------
// App Scanner (reference: red alert card, expandable details, remove button)
// ---------------------------------------------------------------------------
@Composable
fun AppScannerScreen(strings: UiStrings, language: UiLanguage, viewModel: GuardViewModel) {
    val reports by viewModel.appReports.collectAsStateWithLifecycle()
    val scanning by viewModel.isScanning.collectAsStateWithLifecycle()
    val progress by viewModel.scanProgress.collectAsStateWithLifecycle()
    val hasScanned by viewModel.hasScanned.collectAsStateWithLifecycle()
    val risky = reports.filter { it.level >= RiskLevel.MEDIUM }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        ShieldHeader(strings)
        Text(strings.scanTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
        Text(strings.scanBody, style = MaterialTheme.typography.bodyMedium)

        if (scanning) {
            GuardCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    CircularProgressIndicator(modifier = Modifier.size(22.dp))
                    Text(strings.scanningInProgress, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(progress = { progress.coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(10.dp))
                GuardGradientButton(
                    text = strings.stopScan,
                    onClick = { viewModel.cancelScan() },
                    colors = listOf(Color(0xFFC81E1E), Color(0xFFE5484D))
                )
            }
        } else {
            GuardGradientButton(text = "🔍 ${strings.startScanButton}", onClick = { viewModel.scanApps() })
        }

        if (hasScanned) {
            Text("${reports.size} ${strings.appsScanned}", fontWeight = FontWeight.Bold)
            if (risky.isNotEmpty()) {
                // Red alert banner (reference screen 3)
                Box(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp))
                        .background(Color(0xFF2A0E14)).padding(16.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        ShieldBadge(
                            modifier = Modifier.size(48.dp),
                            mode = ShieldBadgeMode.CROSS,
                            shieldColor = Color(0xFFE5484D),
                            symbolColor = Color(0xFFE5484D)
                        )
                        Column {
                            Text(
                                strings.suspiciousAppDetected,
                                color = Color(0xFFFF6B6B),
                                fontWeight = FontWeight.ExtraBold,
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text("${risky.size} • ${strings.highRiskLabel}", color = Color.White, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            SectionTitle(strings.riskyAppsTitle)
            if (risky.isEmpty()) {
                Text(strings.noRiskyApps, style = MaterialTheme.typography.bodyMedium)
            }
            risky.take(30).forEach { report ->
                SuspiciousAppCard(
                    strings, language,
                    label = report.app.label,
                    packageName = report.app.packageName,
                    score = report.score,
                    level = report.level,
                    signalTexts = report.signals.map { signalLabel(language, it.key) }
                )
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun SuspiciousAppCard(
    strings: UiStrings,
    language: UiLanguage,
    label: String,
    packageName: String,
    score: Int,
    level: RiskLevel,
    signalTexts: List<String>
) {
    val context = LocalContext.current
    var expanded by remember(packageName) { mutableStateOf(false) }
    val dangerous = level >= RiskLevel.HIGH

    GuardCard {
        Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.size(52.dp).clip(RoundedCornerShape(14.dp))
                    .background(riskColor(level).copy(alpha = 0.18f))
            ) {
                ShieldBadge(
                    modifier = Modifier.size(38.dp),
                    mode = if (dangerous) ShieldBadgeMode.CROSS else ShieldBadgeMode.BOLT,
                    shieldColor = riskColor(level),
                    symbolColor = riskColor(level)
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(label, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodyLarge)
                Text(packageName, style = MaterialTheme.typography.bodySmall)
            }
            Column(horizontalAlignment = Alignment.End) {
                RiskChip(level)
                Text("$score/100", fontWeight = FontWeight.ExtraBold, color = riskColor(level))
                if (dangerous) {
                    Text(strings.highRiskLabel, color = Color(0xFFE5484D), fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        if (expanded) {
            Spacer(Modifier.height(8.dp))
            signalTexts.take(8).forEach { text -> Text("• $text", style = MaterialTheme.typography.bodyMedium) }
        }
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(
                onClick = { expanded = !expanded },
                modifier = Modifier.weight(1f)
            ) { Text(if (expanded) strings.showLessDetails else strings.moreDetails) }
            if (level >= RiskLevel.MEDIUM) {
                GuardGradientButton(
                    text = strings.uninstallApp,
                    onClick = { GuardIntents.openUninstall(context, packageName) },
                    modifier = Modifier.weight(1f),
                    colors = listOf(Color(0xFFC81E1E), Color(0xFFE5484D))
                )
            }
        }
        if (level >= RiskLevel.MEDIUM) {
            Spacer(Modifier.height(6.dp))
            Text(
                "${strings.openAppSettings} • ${packageName}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.clickable { GuardIntents.openAppDetails(context, packageName) }
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Permission Auditor (reference: light list with allowed/review states)
// ---------------------------------------------------------------------------
private val PermLightBg = Color(0xFFF5F9FC)
private val PermNavy = Color(0xFF0A2540)
private val PermGray = Color(0xFF5B7186)

@Composable
fun PermissionAuditorScreen(strings: UiStrings, language: UiLanguage, viewModel: GuardViewModel) {
    val reports by viewModel.appReports.collectAsStateWithLifecycle()
    val hasScanned by viewModel.hasScanned.collectAsStateWithLifecycle()
    val scanning by viewModel.isScanning.collectAsStateWithLifecycle()
    val watchdog by viewModel.watchdogApps.collectAsStateWithLifecycle()
    val context = LocalContext.current

    data class PermRow(val emoji: String, val signalKey: String, val count: Int, val review: Boolean)

    val rows: List<PermRow> = if (hasScanned) {
        fun countPerm(perm: String) = reports.count { perm in it.app.permissions }
        listOf(
            PermRow("📷", "perm_camera", countPerm(Manifest.permission.CAMERA), false),
            PermRow("🎙️", "perm_record_audio", countPerm(Manifest.permission.RECORD_AUDIO), false),
            PermRow("📍", "perm_access_fine_location", countPerm(Manifest.permission.ACCESS_FINE_LOCATION), false),
            PermRow(
                "♿", "app_accessibility_service",
                reports.count { it.app.hasAccessibilityService }, true
            ),
            PermRow("🔔", "perm_post_notifications", countPerm(Manifest.permission.POST_NOTIFICATIONS), false),
            PermRow(
                "💬", "perm_read_sms",
                reports.count { r -> Manifest.permission.READ_SMS in r.app.permissions || Manifest.permission.SEND_SMS in r.app.permissions },
                true
            )
        )
    } else {
        emptyList()
    }

    Box(modifier = Modifier.fillMaxSize().background(PermLightBg)) {
        Column(
            modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(strings.permissionsTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold, color = PermNavy)
            Text(strings.permissionsBody, style = MaterialTheme.typography.bodyMedium, color = PermGray)

            GuardGradientButton(
                text = if (scanning) strings.scanningButton else strings.startScanButton,
                onClick = { if (!scanning) viewModel.scanApps() }
            )

            if (hasScanned) {
                Text("${reports.size} ${strings.appsScanned}", fontWeight = FontWeight.Bold, color = PermNavy)
                rows.forEach { row ->
                    Column(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Color.White).padding(14.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text(row.emoji, style = MaterialTheme.typography.titleLarge)
                            Column(modifier = Modifier.weight(1f)) {
                                Text(signalLabel(language, row.signalKey), fontWeight = FontWeight.Bold, color = PermNavy, style = MaterialTheme.typography.bodyLarge)
                                Text("${row.count}", style = MaterialTheme.typography.bodySmall, color = PermGray)
                            }
                            Box(
                                Modifier.clip(RoundedCornerShape(50)).background(
                                    if (row.review && row.count > 0) Color(0xFFFFE3E3) else Color(0xFFE7F8EC)
                                ).padding(horizontal = 12.dp, vertical = 6.dp)
                            ) {
                                Text(
                                    if (row.review && row.count > 0) strings.reviewNeededLabel else strings.allowedLabel,
                                    color = if (row.review && row.count > 0) Color(0xFFC81E1E) else Color(0xFF137333),
                                    fontWeight = FontWeight.Bold,
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                        if (row.review && row.count > 0) {
                            Spacer(Modifier.height(8.dp))
                            Text(
                                if (row.signalKey == "app_accessibility_service") strings.accessibilityCount else strings.permissionsBody,
                                style = MaterialTheme.typography.bodySmall, color = PermGray
                            )
                        }
                    }
                }

                // OTP Watchdog: sideloaded apps holding SMS / accessibility /
                // notification powers — the classic OTP-stealing setup.
                Column(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Color.White).padding(14.dp)
                ) {
                    Text(strings.watchdogTitle, fontWeight = FontWeight.ExtraBold, color = PermNavy, style = MaterialTheme.typography.bodyLarge)
                    Spacer(Modifier.height(4.dp))
                    Text(strings.watchdogBody, style = MaterialTheme.typography.bodySmall, color = PermGray)
                    Spacer(Modifier.height(8.dp))
                    if (watchdog.isEmpty()) {
                        Text(
                            strings.watchdogEmpty,
                            style = MaterialTheme.typography.bodyMedium,
                            color = Color(0xFF137333),
                            fontWeight = FontWeight.SemiBold
                        )
                    } else {
                        watchdog.forEach { report ->
                            val app = report.app
                            Column(Modifier.fillMaxWidth().padding(top = 6.dp, bottom = 6.dp)) {
                                Text(app.label, fontWeight = FontWeight.Bold, color = PermNavy, style = MaterialTheme.typography.bodyMedium)
                                Text(app.packageName, style = MaterialTheme.typography.bodySmall, color = PermGray)
                                Text(app.installerPackage ?: "", style = MaterialTheme.typography.bodySmall, color = PermGray)
                                Spacer(Modifier.height(4.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(
                                        onClick = { GuardIntents.openAppDetails(context, app.packageName) },
                                        modifier = Modifier.weight(1f)
                                    ) { Text(strings.openAppSettings) }
                                    OutlinedButton(
                                        onClick = { GuardIntents.openUninstall(context, app.packageName) },
                                        modifier = Modifier.weight(1f)
                                    ) { Text(strings.uninstallApp) }
                                }
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// Active Defense (reference: shield-bolt hero + green activation)
// ---------------------------------------------------------------------------
@Composable
fun DefenseCenterScreen(strings: UiStrings, language: UiLanguage, viewModel: GuardViewModel) {
    val context = LocalContext.current
    val incidents by viewModel.incidents.collectAsStateWithLifecycle()
    val posture by viewModel.posture.collectAsStateWithLifecycle()
    val integrityReports by viewModel.integrityReports.collectAsStateWithLifecycle()
    val remoteState by viewModel.remoteReport.collectAsStateWithLifecycle()
    val usageGranted by viewModel.usageAccessGranted.collectAsStateWithLifecycle()
    val bankingFg by viewModel.bankingForeground.collectAsStateWithLifecycle()
    val openIncidents = incidents.filter {
        it.status == IncidentStatus.DETECTED.name || it.status == IncidentStatus.ACTION_GUIDED.name
    }

    // Live guard state: re-read when the user returns from Settings.
    var resumeTick by remember { mutableStateOf(0) }
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) resumeTick++
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    val tick = resumeTick
    LaunchedEffect(tick) { viewModel.refreshDeviceGuard() }
    val liveEnabled = remember(tick, context) {
        runCatching {
            val enabled = Settings.Secure.getString(
                context.contentResolver, "enabled_accessibility_services"
            ).orEmpty()
            enabled.contains(BuildConfig.APPLICATION_ID)
        }.getOrDefault(false)
    }
    val notifGuardEnabled = remember(tick, context) {
        runCatching {
            Settings.Secure.getString(
                context.contentResolver, "enabled_notification_listeners"
            ).orEmpty().contains("NotificationGuardService")
        }.getOrDefault(false)
    }
    val postureEnabled = posture?.accessibilityPackages?.contains(BuildConfig.APPLICATION_ID) == true
    val guardEnabled = liveEnabled || postureEnabled

    val notifLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        // Result handled by the ON_RESUME refresh above.
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        ShieldHeader(strings)
        Text(strings.defenseTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
        Text(strings.defenseBody, style = MaterialTheme.typography.bodyMedium)

        // Shield-bolt hero
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            ShieldBadge(
                modifier = Modifier.size(130.dp),
                mode = ShieldBadgeMode.BOLT,
                shieldColor = Color(0xFF19B8FF),
                symbolColor = Color(0xFFFFC53D)
            )
            Text(strings.defenseLiveTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.ExtraBold, color = MaterialTheme.colorScheme.primary)
            Text(strings.defenseLiveSubtitle, style = MaterialTheme.typography.bodyMedium)
        }

        // Live monitoring checklist (real guard state)
        GuardCard {
            val rows = listOf(
                Pair(strings.realtimeGuardTitle, guardEnabled),
                Pair(strings.screenLockOn, posture?.screenLockSet == true),
                Pair(strings.accessibilityLabel, (posture?.accessibilityPackages?.size ?: 0) > 0),
                Pair(strings.overlayAppsMsg, (posture?.overlayCapablePackages?.size ?: 0) > 0)
            )
            rows.forEach { (label, active) ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.padding(vertical = 5.dp)
                ) {
                    Text(
                        if (active) "✓" else "•",
                        color = if (active) Color(0xFF35D435) else MaterialTheme.colorScheme.onSurfaceVariant,
                        fontWeight = FontWeight.ExtraBold,
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(label, style = MaterialTheme.typography.bodyLarge)
                }
            }
            Spacer(Modifier.height(8.dp))
            Text(
                if (guardEnabled) strings.guardEnabledMsg else strings.guardDisabledMsg,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Bold,
                color = if (guardEnabled) riskColor(RiskLevel.SAFE) else riskColor(RiskLevel.MEDIUM)
            )
        }

        // Posture details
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
                    color = if (postureSnapshot.possiblyRooted) riskColor(RiskLevel.HIGH) else riskColor(RiskLevel.SAFE)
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

        // Transaction Shield (UsageStats foreground awareness)
        GuardCard {
            SectionTitle(strings.shieldTitle)
            if (!usageGranted) {
                Text(strings.shieldUsageNeeded, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = {
                        runCatching {
                            context.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text(strings.shieldOpenUsageSettings) }
            } else {
                val active = bankingFg == true
                Text(
                    if (active) strings.shieldBankingActive else strings.shieldBankingIdle,
                    color = if (active) riskColor(RiskLevel.HIGH) else riskColor(RiskLevel.SAFE),
                    fontWeight = FontWeight.Bold,
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }

        // Remote-access apps (AnyDesk/TeamViewer social-engineering channel)
        GuardCard {
            SectionTitle(strings.remoteTitle)
            val remote = remoteState
            if (remote == null) {
                Text("…", style = MaterialTheme.typography.bodyMedium)
            } else if (remote.findings.isEmpty()) {
                Text(
                    strings.remoteNone,
                    color = riskColor(RiskLevel.SAFE),
                    fontWeight = FontWeight.SemiBold,
                    style = MaterialTheme.typography.bodyMedium
                )
            } else {
                remote.findings.forEach { finding ->
                    Text(
                        "⚠ ${finding.displayName} — " +
                            if (finding.running) strings.remoteRunningLabel else strings.remoteInstalledLabel,
                        color = riskColor(RiskLevel.HIGH),
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }

        // Official BaridiMob integrity (package + signature + installer)
        GuardCard {
            SectionTitle(strings.integrityOfficialTitle)
            if (integrityReports.isEmpty()) {
                Text("…", style = MaterialTheme.typography.bodyMedium)
            } else {
                integrityReports.forEach { report ->
                    val facts = report.facts
                    Text(
                        "${facts.serviceName} (${facts.packageName})",
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.bodyMedium
                    )
                    val (verdictText, verdictColor) = when (report.verdict) {
                        IntegrityChecker.Verdict.OFFICIAL_VERIFIED ->
                            strings.integrityVerified to riskColor(RiskLevel.SAFE)
                        IntegrityChecker.Verdict.OFFICIAL_BAD_SIGNATURE ->
                            strings.integrityBadSignature to riskColor(RiskLevel.CRITICAL)
                        IntegrityChecker.Verdict.OFFICIAL_UNVERIFIED_FINGERPRINT ->
                            strings.integrityUnverified to riskColor(RiskLevel.MEDIUM)
                        IntegrityChecker.Verdict.NOT_INSTALLED ->
                            strings.integrityNotInstalled to riskColor(RiskLevel.MEDIUM)
                    }
                    Text(
                        verdictText,
                        color = verdictColor,
                        fontWeight = FontWeight.SemiBold,
                        style = MaterialTheme.typography.bodyMedium
                    )
                    if (facts.installed) {
                        Text(
                            "${strings.integrityFingerprint}: ${facts.certSha256 ?: "—"}",
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (report.suspiciousInstaller) {
                            Text(
                                strings.integritySideloadedOfficial,
                                color = riskColor(RiskLevel.CRITICAL),
                                fontWeight = FontWeight.Bold,
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                    }
                }
            }
        }

        // Notification Guard (links inside notifications, opt-in)
        GuardCard {
            SectionTitle(strings.notifGuardTitle)
            Text(strings.notifGuardBody, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(6.dp))
            Text(
                if (notifGuardEnabled) strings.notifGuardOn else strings.notifGuardOff,
                color = if (notifGuardEnabled) riskColor(RiskLevel.SAFE) else riskColor(RiskLevel.MEDIUM),
                fontWeight = FontWeight.Bold,
                style = MaterialTheme.typography.bodyMedium
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = {
                    runCatching {
                        context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text(strings.notifGuardOpenSettings) }
        }

        GuardGradientButton(
            text = if (guardEnabled) "🛡️ ${strings.defenseShieldOn}" else "🛡️ ${strings.defenseShieldOff}",
            onClick = {
                if (!guardEnabled) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        ContextCompat.checkSelfPermission(
                            context, Manifest.permission.POST_NOTIFICATIONS
                        ) != PackageManager.PERMISSION_GRANTED
                    ) {
                        notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    } else {
                        GuardIntents.openAccessibilitySettings(context)
                    }
                }
            },
            colors = if (guardEnabled) listOf(Color(0xFF137333), Color(0xFF1DB954))
                     else listOf(Color(0xFF0B6FE0), Color(0xFF19B8FF))
        )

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
                color = if (feedback) riskColor(RiskLevel.SAFE) else riskColor(RiskLevel.MEDIUM)
            )
        }

        Spacer(Modifier.height(8.dp))
        OutlinedButton(onClick = { viewModel.markFalsePositive(incident) }, modifier = Modifier.fillMaxWidth()) {
            Text(strings.falsePositiveButton)
        }
    }
}

// ---------------------------------------------------------------------------
// Security Reports
// ---------------------------------------------------------------------------
@Composable
fun ReportsScreen(strings: UiStrings, viewModel: GuardViewModel) {
    val context = LocalContext.current
    val incidents by viewModel.incidents.collectAsStateWithLifecycle()
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        ShieldHeader(strings)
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
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = {
                        val body = buildString {
                            appendLine("${incident.title} — ${incident.score}/100 (${incident.level})")
                            appendLine("${incident.category} • ${incident.status}")
                            if (incident.detail.isNotBlank()) appendLine(incident.detail)
                        }
                        GuardIntents.shareText(context, strings.saveReportAction, body)
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text(strings.saveReportAction) }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}
