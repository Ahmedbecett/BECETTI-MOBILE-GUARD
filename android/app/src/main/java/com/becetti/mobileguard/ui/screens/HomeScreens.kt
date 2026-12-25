package com.becetti.mobileguard.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.becetti.mobileguard.R
import com.becetti.mobileguard.core.engine.OfficialRegistry
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.ui.GuardViewModel
import com.becetti.mobileguard.ui.UiStrings
import com.becetti.mobileguard.ui.components.GuardCard
import com.becetti.mobileguard.ui.components.GuardGradientButton
import com.becetti.mobileguard.ui.components.SectionTitle
import com.becetti.mobileguard.ui.components.ShieldBadge
import com.becetti.mobileguard.ui.components.ShieldBadgeMode
import com.becetti.mobileguard.ui.components.ShieldHeader
import com.becetti.mobileguard.ui.components.riskColor
import android.app.Activity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.ui.platform.LocalContext
import com.becetti.mobileguard.service.vpn.BlockEvent
import com.becetti.mobileguard.service.vpn.BlockKind
import com.becetti.mobileguard.ui.components.GuardIntents




@Composable
fun DashboardScreen(
    strings: UiStrings,
    viewModel: GuardViewModel,
    onNavigate: (String) -> Unit
) {
    val incidents by viewModel.incidents.collectAsStateWithLifecycle()
    val openCount = viewModel.openIncidentCount(incidents)
    val worst = viewModel.worstOpenLevel(incidents)
    val protectionIndex = 100 - (incidents
        .filter { it.status == "DETECTED" || it.status == "ACTION_GUIDED" }
        .maxOfOrNull { it.score } ?: 0)

    val danger = worst >= RiskLevel.HIGH
    val heroTitle = when {
        danger -> strings.statusDangerTitle
        openCount > 0 -> strings.statusAttentionTitle
        else -> strings.yourPhoneProtected
    }
    val heroBody = when {
        danger -> strings.statusDangerBody
        openCount > 0 -> strings.statusAttentionBody
        else -> strings.noThreatsNow
    }
    val heroColor = when {
        danger -> riskColor(RiskLevel.CRITICAL)
        openCount > 0 -> riskColor(RiskLevel.MEDIUM)
        else -> Color(0xFF35D435)
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            Box(modifier = Modifier.weight(1f)) { ShieldHeader(strings) }
            IconButton(onClick = { onNavigate("settings") }) {
                Text("⚙️", fontSize = 22.sp)
            }
        }

        // Hero: glowing shield + live status + protection index + quick scan CTA
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(24.dp))
                .background(
                    Brush.verticalGradient(
                        listOf(
                            MaterialTheme.colorScheme.surface,
                            MaterialTheme.colorScheme.background
                        )
                    )
                )
                .padding(22.dp)
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Canvas(modifier = Modifier.size(190.dp)) {
                        drawCircle(
                            brush = Brush.radialGradient(
                                listOf(Color(0xFF19B8FF).copy(alpha = 0.35f), Color.Transparent)
                            ),
                            radius = size.minDimension / 2f
                        )
                    }
                    ShieldBadge(
                        modifier = Modifier.size(148.dp),
                        mode = if (danger) ShieldBadgeMode.CROSS else ShieldBadgeMode.CHECK,
                        shieldColor = if (danger) Color(0xFFE5484D) else Color(0xFF19B8FF),
                        symbolColor = heroColor
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier.size(28.dp).clip(CircleShape)
                            .background(if (danger) Color(0xFFE5484D) else Color(0xFF35D435))
                    ) {
                        Text(if (danger) "!" else "✓", color = Color.White, fontWeight = FontWeight.ExtraBold)
                    }
                    Text(
                        heroTitle,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.ExtraBold,
                        color = heroColor
                    )
                }
                Text(
                    heroBody,
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Center
                )
                Box(
                    modifier = Modifier.clip(CircleShape)
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(horizontal = 16.dp, vertical = 7.dp)
                ) {
                    Text(
                        "${strings.protectionIndexLabel}: $protectionIndex/100",
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                Text(
                    "${strings.openIncidents}: $openCount",
                    fontWeight = FontWeight.Bold
                )
                GuardGradientButton(
                    text = "🔍 ${strings.startQuickScan}",
                    onClick = { onNavigate("quickscan") }
                )
            }
        }

        SectionTitle(strings.quickActions)

        val tiles: List<Triple<String, String, String>> = listOf(
            Triple("⚡", strings.startQuickScan, "quickscan"),
            Triple("💬", strings.actCheckMessage, "analyze_sms"),
            Triple("🔗", strings.actCheckUrl, "analyze_url"),
            Triple("📱", strings.actAppScan, "scan"),
            Triple("🏦", strings.actBankingShield, "banking"),
            Triple("💳", strings.edahabiaTitle, "edahabia"),
            Triple("🔐", strings.actPermissions, "permissions"),
            Triple("🛡️", strings.actDefenseCenter, "defense"),
            Triple("🤖", strings.assistantTitle, "assistant"),
            Triple("🚨", strings.actEmergency, "emergency"),
            Triple("🌐", strings.actNetwork, "network"),
            Triple("📄", strings.actReports, "reports"),
            Triple("⚙️", strings.actPrivacy, "settings")
        )
        tiles.chunked(2).forEach { rowTiles ->
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
                rowTiles.forEach { (emoji, label, route) ->
                    Card(
                        onClick = { onNavigate(route) },
                        modifier = Modifier.weight(1f).height(98.dp),
                        shape = RoundedCornerShape(20.dp),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.30f)),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.Center,
                            modifier = Modifier.fillMaxWidth().padding(8.dp)
                        ) {
                            Text(emoji, fontSize = 27.sp)
                            Spacer(Modifier.height(6.dp))
                            Text(
                                label,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Bold,
                                textAlign = TextAlign.Center
                            )
                        }
                    }
                }
                if (rowTiles.size == 1) Spacer(Modifier.weight(1f))
            }
        }

        // Footer feature strip (reference bottom band)
        GuardCard {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                listOf(
                    "🛡️" to strings.footerPrevent,
                    "🏦" to strings.footerBanking,
                    "🤖" to strings.footerAi,
                    "⚡" to strings.footerFast,
                    "📱" to strings.footerAndroid
                ).forEach { (emoji, label) ->
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.weight(1f).padding(horizontal = 2.dp)
                    ) {
                        Text(emoji, fontSize = 21.sp)
                        Text(label, style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center)
                    }
                }
            }
        }
        Spacer(Modifier.height(20.dp))
    }
}

private val HomeLightBg = Color(0xFFF5F9FC)
private val HomeNavyText = Color(0xFF0A2540)
private val HomeGrayText = Color(0xFF5B7186)

@Composable
fun BankingShieldScreen(
    strings: UiStrings,
    viewModel: GuardViewModel,
    onAnalyzeMessage: () -> Unit,
    onAnalyzeUrl: () -> Unit,
    onEmergency: () -> Unit,
    onEdahabia: () -> Unit
) {
    var showGuide by remember { mutableStateOf(false) }
    val incidents by viewModel.incidents.collectAsStateWithLifecycle()
    val bankingOpen = incidents.count {
        it.category.contains("BANKING") && (it.status == "DETECTED" || it.status == "ACTION_GUIDED")
    }

    Box(modifier = Modifier.fillMaxSize().background(HomeLightBg)) {
        Column(
            modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Text(
                strings.bankingTitle,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.ExtraBold,
                color = HomeNavyText,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth()
            )
            Text(
                strings.bankingSubtitle,
                style = MaterialTheme.typography.bodyMedium,
                color = HomeGrayText,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth()
            )

            // Brand card (official channels)
            Box(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(Color.White).padding(18.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier.size(66.dp).clip(RoundedCornerShape(14.dp))
                            .background(Color(0xFFFFD21F))
                    ) {
                        Text("بريد\nالجزائر", color = HomeNavyText, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center)
                    }
                    Spacer(Modifier.size(14.dp))
                    Column {
                        Text("بريدي موب", color = HomeNavyText, fontWeight = FontWeight.ExtraBold, style = MaterialTheme.typography.titleLarge)
                        Text("BaridiMob", color = Color(0xFF0B6FE0), fontWeight = FontWeight.ExtraBold, style = MaterialTheme.typography.titleMedium)
                    }
                }
            }
            Text(
                strings.officialChannelsBody,
                style = MaterialTheme.typography.bodyMedium,
                color = HomeGrayText
            )
            Text(
                "✓ ${OfficialRegistry.OFFICIAL_DOMAIN_SUFFIXES.joinToString(", ")}",
                fontWeight = FontWeight.Bold, color = HomeNavyText
            )
            OfficialRegistry.OFFICIAL_PACKAGES.forEach { (pkg, name) ->
                Text("✓ $name — $pkg", style = MaterialTheme.typography.bodySmall, color = HomeGrayText)
            }

            // Safety status (reflects locally recorded banking incidents)
            Box(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp))
                    .background(if (bankingOpen > 0) Color(0xFFFFF1E5) else Color(0xFFE7F8EC))
                    .padding(16.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    ShieldBadge(
                        modifier = Modifier.size(46.dp),
                        mode = if (bankingOpen > 0) ShieldBadgeMode.CROSS else ShieldBadgeMode.CHECK,
                        shieldColor = if (bankingOpen > 0) Color(0xFFF76B15) else Color(0xFF2EBA5B),
                        symbolColor = if (bankingOpen > 0) Color(0xFFF76B15) else Color(0xFF2EBA5B)
                    )
                    Column {
                        Text(
                            if (bankingOpen > 0) strings.statusDangerTitle else strings.bankingSafeTitle,
                            fontWeight = FontWeight.ExtraBold, color = HomeNavyText,
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            if (bankingOpen > 0) strings.statusDangerBody else strings.bankingSafeBody,
                            color = HomeGrayText, style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            }

            // Real capabilities checklist
            Box(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Color.White).padding(16.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    listOf(strings.actCheckUrl, strings.actAppScan, strings.defenseLiveTitle).forEach { label ->
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("✓", color = Color(0xFF2EBA5B), fontWeight = FontWeight.ExtraBold, style = MaterialTheme.typography.titleMedium)
                            Text(label, color = HomeNavyText, style = MaterialTheme.typography.bodyLarge)
                        }
                    }
                }
            }

            GuardGradientButton(
                text = strings.bankingGuideTitle,
                onClick = { showGuide = !showGuide }
            )
            if (showGuide) {
                Box(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Color.White).padding(16.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(strings.emergencyCardTitle, fontWeight = FontWeight.ExtraBold, color = HomeNavyText, style = MaterialTheme.typography.titleMedium)
                        Text(strings.emergencyCardBody, color = HomeGrayText, style = MaterialTheme.typography.bodyMedium)
                        Button(onClick = onEmergency, modifier = Modifier.fillMaxWidth()) { Text(strings.actEmergency) }
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                Button(onClick = onAnalyzeMessage, modifier = Modifier.weight(1f)) { Text(strings.actCheckMessage) }
                OutlinedButton(onClick = onAnalyzeUrl, modifier = Modifier.weight(1f)) { Text(strings.actCheckUrl) }
            }
            OutlinedButton(onClick = onEdahabia, modifier = Modifier.fillMaxWidth()) {
                Text("💳 ${strings.edahabiaTitle}")
            }

            Box(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp))
                    .background(Color(0xFFFFF3C4)).padding(16.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(strings.neverShareTitle, color = Color(0xFF7A5B00), fontWeight = FontWeight.ExtraBold, style = MaterialTheme.typography.titleMedium)
                    Text(strings.neverShareBody, color = HomeNavyText, style = MaterialTheme.typography.bodyMedium)
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

@Composable
fun NetworkProtectionScreen(strings: UiStrings, viewModel: GuardViewModel) {
    val blocklist by viewModel.localBlocklist.collectAsStateWithLifecycle()
    val stats by viewModel.firewallStats.collectAsStateWithLifecycle()
    val recentBlocks by viewModel.recentBlocks.collectAsStateWithLifecycle()
    val networkReport by viewModel.networkReport.collectAsStateWithLifecycle()
    val isNetworkRefreshing by viewModel.isNetworkRefreshing.collectAsStateWithLifecycle()
    val posture by viewModel.posture.collectAsStateWithLifecycle()
    val appReports by viewModel.appReports.collectAsStateWithLifecycle()
    val blockedApps by viewModel.blockedAppPackages.collectAsStateWithLifecycle()
    val context = LocalContext.current

    // System VPN consent: prepare() returns an intent until the user has
    // granted the (one-time) permission; only then do we start the service.
    val vpnConsentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            viewModel.startFirewall()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(strings.networkTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)

        // ---------- Local VPN firewall ----------
        GuardCard {
            SectionTitle(strings.firewallStatusTitle)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    if (stats.running) strings.firewallOn else strings.firewallOff,
                    color = if (stats.running) Color(0xFF1B8A3C) else Color(0xFFB3261E),
                    fontWeight = FontWeight.ExtraBold,
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    "${strings.firewallActiveConns}: ${stats.activeConnections}",
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Spacer(Modifier.height(8.dp))
            Text(strings.firewallExplain, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(12.dp))
            if (stats.running) {
                GuardGradientButton(
                    text = strings.firewallStop,
                    onClick = { viewModel.stopFirewall() },
                    colors = listOf(Color(0xFFB3261E), Color(0xFFE05252))
                )
            } else {
                GuardGradientButton(
                    text = strings.firewallStart,
                    onClick = {
                        val consent = viewModel.firewallPrepareIntent()
                        if (consent != null) {
                            vpnConsentLauncher.launch(consent)
                        } else {
                            viewModel.startFirewall()
                        }
                    }
                )
            }
            Spacer(Modifier.height(12.dp))
            StatRow(strings.firewallDnsBlocked, stats.dnsQueriesBlocked.toString())
            StatRow(strings.firewallIpBlocked, stats.ipBlocked.toString())
            StatRow(strings.firewallAppBlocked, stats.appBlocked.toString())
            StatRow(strings.firewallPackets, stats.packetsForwarded.toString())
        }

        // ---------- Recent blocks ----------
        GuardCard {
            SectionTitle(strings.firewallRecent)
            if (recentBlocks.isEmpty()) {
                Text(strings.firewallNoBlocks, style = MaterialTheme.typography.bodyMedium)
            } else {
                recentBlocks.take(15).forEach { event ->
                    Text(blockEventLine(strings, event), style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        // ---------- Network & Wi-Fi inspector ----------
        GuardCard {
            SectionTitle(strings.netInspectorTitle)
            val report = networkReport
            if (report == null) {
                Text("…", style = MaterialTheme.typography.bodyMedium)
            } else {
                StatRow(
                    strings.netSsid,
                    listOfNotNull(
                        report.ssid,
                        report.wifiEncryption?.let { "[$it]" }
                    ).joinToString(" ").ifEmpty { "—" }
                )
                StatRow(strings.netGateway, report.gatewayIp ?: "—")
                StatRow(
                    strings.netDns,
                    if (report.dnsServers.isEmpty()) "—" else report.dnsServers.joinToString(", ")
                )
                Spacer(Modifier.height(6.dp))
                if (report.arpSuspect) {
                    Text(
                        strings.netArpSuspect,
                        color = Color(0xFFB3261E),
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.bodyMedium
                    )
                } else {
                    Text(
                        strings.netArpOk,
                        color = Color(0xFF1B8A3C),
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = { viewModel.refreshNetworkReport() },
                enabled = !isNetworkRefreshing,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(strings.netRefresh)
            }
        }

        // ---------- Device integrity ----------
        GuardCard {
            SectionTitle(strings.integrityTitle)
            val p = posture
            if (p == null) {
                Text("…", style = MaterialTheme.typography.bodyMedium)
            } else {
                IntegrityRow(strings.integrityRoot, p.possiblyRooted, strings)
                IntegrityRow(strings.integrityAdb, p.adbEnabled, strings)
                IntegrityRow(strings.integrityDevOptions, p.developerOptionsEnabled, strings)
                Spacer(Modifier.height(6.dp))
                when {
                    p.untrustedUserCaCount > 0 -> Text(
                        strings.netCaAlert,
                        color = Color(0xFFB3261E),
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.bodyMedium
                    )
                    else -> Text(
                        strings.netCaUnknown,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                if (p.mitmToolPackages.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "${strings.netMitmPresent} ${p.mitmToolPackages.joinToString(", ")}",
                        color = Color(0xFFB3261E),
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }

        // ---------- Link Guard ----------
        GuardCard {
            SectionTitle(strings.linkGuardTitle)
            Text(strings.linkGuardBody, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = { GuardIntents.openAccessibilitySettings(context) },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(strings.linkGuardOpenSettings)
            }
        }

        // ---------- Per-app internet blocking ----------
        GuardCard {
            SectionTitle(strings.appBlockTitle)
            Text(strings.appBlockBody, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(10.dp))
            if (appReports.isEmpty()) {
                Text(strings.appBlockNeedsScan, style = MaterialTheme.typography.bodyMedium)
            } else {
                appReports.take(40).forEach { report ->
                    val pkg = report.app.packageName
                    val isBlocked = pkg in blockedApps
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(report.app.label, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodyMedium)
                            Text(pkg, style = MaterialTheme.typography.bodySmall)
                        }
                        TextButton(onClick = { viewModel.setAppInternetBlocked(pkg, !isBlocked) }) {
                            Text(
                                if (isBlocked) strings.appUnblockAction else strings.appBlockAction,
                                color = if (isBlocked) Color(0xFF1B8A3C) else Color(0xFFB3261E),
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
            }
        }

        // ---------- Local verified blocklist ----------
        GuardCard {
            Text(strings.networkBody, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(10.dp))
            Text(
                "${strings.localBlocklist}: ${blocklist.size}",
                fontWeight = FontWeight.Bold
            )
            blocklist.take(20).forEach { domain ->
                Text("⛔ $domain", style = MaterialTheme.typography.bodySmall)
            }
        }
        GuardCard {
            SectionTitle(strings.firewallStatusTitle)
            Text(strings.networkPhaseNote, style = MaterialTheme.typography.bodyMedium)
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun StatRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, style = MaterialTheme.typography.bodyMedium)
        Text(value, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun IntegrityRow(label: String, detected: Boolean, strings: UiStrings) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, style = MaterialTheme.typography.bodyMedium)
        Text(
            if (detected) strings.integrityDetected else strings.integrityClean,
            color = if (detected) Color(0xFFB3261E) else Color(0xFF1B8A3C),
            fontWeight = FontWeight.Bold,
            style = MaterialTheme.typography.bodyMedium
        )
    }
}

private fun blockEventLine(strings: UiStrings, event: BlockEvent): String {
    val kindLabel = when (event.kind) {
        BlockKind.DNS_DOMAIN -> "DNS"
        BlockKind.DESTINATION_IP -> "IP"
        BlockKind.APP_BLOCKED -> "APP"
    }
    val what = event.packageName ?: event.host ?: event.destinationIp ?: "—"
    val port = event.destinationPort?.let { ":$it" } ?: ""
    return "⛔ [$kindLabel] $what$port"
}


@Composable
private fun BecettiNavyLightForHero() = androidx.compose.ui.graphics.Color(0xFF0A2A52)
