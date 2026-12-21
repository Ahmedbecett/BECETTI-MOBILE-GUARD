package com.becetti.mobileguard.ui.screens

import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.becetti.mobileguard.core.engine.AssistantEngine
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.ui.GuardViewModel
import com.becetti.mobileguard.ui.UiStrings
import com.becetti.mobileguard.ui.components.GuardCard
import com.becetti.mobileguard.ui.components.GuardGradientButton
import com.becetti.mobileguard.ui.components.RiskChip
import com.becetti.mobileguard.ui.components.SectionTitle
import com.becetti.mobileguard.ui.components.ShieldBadge
import com.becetti.mobileguard.ui.components.ShieldBadgeMode
import com.becetti.mobileguard.ui.components.ShieldHeader
import com.becetti.mobileguard.ui.components.riskColor

// ---------------------------------------------------------------------------
// Quick Scan (reference: concentric glowing rings + phase checklist)
// ---------------------------------------------------------------------------
@Composable
fun QuickScanScreen(
    strings: UiStrings,
    viewModel: GuardViewModel,
    onOpenDefense: () -> Unit,
    onOpenScan: () -> Unit
) {
    val scanning by viewModel.isScanning.collectAsStateWithLifecycle()
    val progress by viewModel.scanProgress.collectAsStateWithLifecycle()
    val hasScanned by viewModel.hasScanned.collectAsStateWithLifecycle()
    val reports by viewModel.appReports.collectAsStateWithLifecycle()
    val incidents by viewModel.incidents.collectAsStateWithLifecycle()

    val riskyCount = reports.count { it.level >= RiskLevel.MEDIUM }
    val openIncidents = viewModel.openIncidentCount(incidents)
    val complete = hasScanned && !scanning

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        ShieldHeader(strings)
        Text(strings.quickScanTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
        Text(strings.quickScanBody, style = MaterialTheme.typography.bodyMedium)

        // Concentric rings with a real-progress arc, shield in the centre.
        Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxWidth().height(240.dp)) {
            Canvas(modifier = Modifier.size(230.dp)) {
                val r = size.minDimension / 2f
                listOf(0.98f to 0.25f, 0.80f to 0.45f, 0.62f to 0.65f).forEach { (fraction, alpha) ->
                    drawCircle(
                        color = Color(0xFF19B8FF).copy(alpha = alpha),
                        radius = r * fraction,
                        style = Stroke(width = 2.dp.toPx())
                    )
                }
                drawArc(
                    color = Color(0xFF19B8FF),
                    startAngle = -90f,
                    sweepAngle = 360f * progress.coerceIn(0f, 1f),
                    useCenter = false,
                    topLeft = androidx.compose.ui.geometry.Offset(r * 0.04f, r * 0.04f),
                    size = androidx.compose.ui.geometry.Size(r * 1.92f, r * 1.92f),
                    style = Stroke(width = 7.dp.toPx(), cap = StrokeCap.Round)
                )
            }
            ShieldBadge(
                modifier = Modifier.size(118.dp),
                mode = ShieldBadgeMode.CHECK,
                shieldColor = Color(0xFF19B8FF),
                symbolColor = if (complete) Color(0xFF35D435) else Color(0xFF19B8FF)
            )
        }

        Text(
            when {
                scanning -> strings.scanningInProgress
                complete -> strings.scanCompleteTitle
                else -> strings.quickScanBody
            },
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.align(Alignment.CenterHorizontally)
        )
        Text(
            "${(progress * 100).toInt()}%",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.ExtraBold,
            color = if (complete) Color(0xFF35D435) else MaterialTheme.colorScheme.primary,
            modifier = Modifier.align(Alignment.CenterHorizontally)
        )

        GuardCard {
            val phases = listOf(
                strings.quickPhaseApps to (progress >= 0.75f),
                strings.quickPhasePermissions to (progress >= 0.85f),
                strings.quickPhaseSystem to (progress >= 0.92f),
                strings.quickPhaseThreats to (progress >= 1f)
            )
            phases.forEach { (label, done) ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.padding(vertical = 5.dp)
                ) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .size(26.dp)
                            .clip(CircleShape)
                            .background(if (done) Color(0xFF35D435) else MaterialTheme.colorScheme.surfaceVariant)
                    ) {
                        Text(if (done) "✓" else "•", color = Color.White, fontWeight = FontWeight.Bold)
                    }
                    Text(label, style = MaterialTheme.typography.bodyLarge)
                }
            }
        }

        if (scanning) {
            GuardGradientButton(
                text = strings.stopScan,
                onClick = { viewModel.cancelScan() },
                colors = listOf(Color(0xFFC81E1E), Color(0xFFE5484D))
            )
        } else {
            GuardGradientButton(
                text = if (hasScanned) strings.startQuickScan else strings.startQuickScan,
                onClick = { viewModel.scanApps() }
            )
        }

        if (complete) {
            GuardCard {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("${strings.appsScanned}: ${reports.size}", fontWeight = FontWeight.Bold)
                    Text("${strings.riskyAppsTitle}: $riskyCount", fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.height(4.dp))
                Text("${strings.openIncidents}: $openIncidents", fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(onClick = onOpenScan, modifier = Modifier.weight(1f)) {
                        Text(strings.actAppScan)
                    }
                    Button(onClick = onOpenDefense, modifier = Modifier.weight(1f)) {
                        Text(strings.actDefenseCenter)
                    }
                }
            }
        }
        Spacer(Modifier.height(20.dp))
    }
}

// ---------------------------------------------------------------------------
// Edahabia Protection (reference: light screen, golden card, green safety)
// ---------------------------------------------------------------------------
private val LightBg = Color(0xFFF5F9FC)
private val NavyText = Color(0xFF0A2540)
private val GrayText = Color(0xFF5B7186)
private val GreenDarkText = Color(0xFF137333)

@Composable
fun EdahabiaScreen(
    strings: UiStrings,
    viewModel: GuardViewModel,
    onAnalyzeMessage: () -> Unit,
    onAnalyzeUrl: () -> Unit,
    onEmergency: () -> Unit
) {
    var showTips by remember { mutableStateOf(false) }
    val incidents by viewModel.incidents.collectAsStateWithLifecycle()
    val bankingOpen = incidents.count {
        it.category.contains("BANKING") && (it.status == "DETECTED" || it.status == "ACTION_GUIDED")
    }

    Box(modifier = Modifier.fillMaxSize().background(LightBg)) {
        Column(
            modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Text(
                strings.edahabiaTitle,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.ExtraBold,
                color = NavyText,
                modifier = Modifier.align(Alignment.CenterHorizontally)
            )
            Text(
                strings.edahabiaSubtitle,
                style = MaterialTheme.typography.bodyMedium,
                color = GrayText,
                modifier = Modifier.align(Alignment.CenterHorizontally)
            )

            // Golden card artwork (drawn, no fake imagery)
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(20.dp))
                    .background(Brush.linearGradient(listOf(Color(0xFFFFD84D), Color(0xFFFFA726))))
                    .padding(20.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier.size(width = 58.dp, height = 40.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .background(Color(0xFFE8B93B))
                    ) { Text("💳", style = MaterialTheme.typography.titleLarge) }
                    Column {
                        Text("الذهبية", color = NavyText, fontWeight = FontWeight.ExtraBold, style = MaterialTheme.typography.titleLarge)
                        Text("EDAHABIA • GOLDEN CARD", color = NavyText, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodySmall)
                    }
                    Spacer(Modifier.weight(1f))
                    ShieldBadge(
                        modifier = Modifier.size(44.dp),
                        mode = ShieldBadgeMode.CHECK,
                        shieldColor = Color(0xFF137333),
                        symbolColor = Color(0xFF137333)
                    )
                }
            }

            // Safety status (honest: reflects locally recorded banking incidents)
            Box(
                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp))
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
                            if (bankingOpen > 0) strings.statusDangerTitle else strings.edahabiaSafeTitle,
                            fontWeight = FontWeight.ExtraBold, color = NavyText,
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            if (bankingOpen > 0) strings.statusDangerBody else strings.edahabiaSafeBody,
                            color = GrayText, style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            }

            // Capability checklist (real features of the app)
            listOf(strings.actCheckMessage, strings.actCheckUrl, strings.footerBanking).forEach { label ->
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("✓", color = Color(0xFF2EBA5B), fontWeight = FontWeight.ExtraBold, style = MaterialTheme.typography.titleMedium)
                    Text(label, color = NavyText, style = MaterialTheme.typography.bodyLarge)
                }
            }

            GuardGradientButton(
                text = if (showTips) strings.showLessDetails else strings.edahabiaTipsTitle,
                onClick = { showTips = !showTips }
            )
            if (showTips) {
                Box(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp))
                        .background(Color.White).padding(16.dp)
                ) {
                    Text(strings.edahabiaTipsBody, color = NavyText, style = MaterialTheme.typography.bodyMedium)
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                Button(onClick = onAnalyzeMessage, modifier = Modifier.weight(1f)) { Text(strings.actCheckMessage) }
                OutlinedButton(onClick = onAnalyzeUrl, modifier = Modifier.weight(1f)) { Text(strings.actCheckUrl) }
            }
            OutlinedButton(onClick = onEmergency, modifier = Modifier.fillMaxWidth()) {
                Text(strings.actEmergency)
            }

            Box(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp))
                    .background(Color(0xFFFFF3C4)).padding(16.dp)
            ) {
                Text("⚠ ${strings.edahabiaNeverShare}", color = Color(0xFF7A5B00), fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodyLarge)
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// AI Security Assistant (chat over the real on-device engines)
// ---------------------------------------------------------------------------
@Composable
fun AssistantScreen(strings: UiStrings, viewModel: GuardViewModel) {
    val messages by viewModel.assistantMessages.collectAsStateWithLifecycle()
    val thinking by viewModel.isAssistantThinking.collectAsStateWithLifecycle()
    var input by remember { mutableStateOf("") }

    Column(modifier = Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        ShieldHeader(strings)
        Text(strings.assistantTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
        Text(strings.assistantSubtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)

        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.size(76.dp).clip(CircleShape)
                    .background(Brush.radialGradient(listOf(Color(0xFF19B8FF).copy(alpha = 0.45f), Color(0xFF0A2A52))))
            ) { Text("🤖", style = MaterialTheme.typography.headlineSmall) }
            GuardCard(modifier = Modifier.weight(1f)) {
                Text(strings.assistantGreetingBubble, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodyLarge)
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            listOf(strings.assistantSampleLink, strings.assistantSampleMessage, strings.assistantSampleTips)
                .forEach { sample ->
                    OutlinedButton(
                        onClick = { viewModel.askAssistant(sample) },
                        modifier = Modifier.weight(1f)
                    ) { Text(sample, style = MaterialTheme.typography.bodySmall) }
                }
        }

        LazyColumn(modifier = Modifier.weight(1f).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items(messages) { message ->
                if (message.fromUser) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        Box(
                            Modifier.clip(RoundedCornerShape(18.dp))
                                .background(MaterialTheme.colorScheme.primary)
                                .padding(12.dp)
                        ) {
                            Text(message.text, color = MaterialTheme.colorScheme.onPrimary, style = MaterialTheme.typography.bodyLarge)
                        }
                    }
                } else {
                    val reply = assistantReplyText(strings, message.topic)
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                        GuardCard {
                            Text(reply, style = MaterialTheme.typography.bodyLarge)
                            val result = message.result
                            if (result != null) {
                                Spacer(Modifier.height(8.dp))
                                Text(strings.replyResultIntro, fontWeight = FontWeight.Bold)
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text(
                                        "${result.score}/100",
                                        color = riskColor(result.level),
                                        fontWeight = FontWeight.ExtraBold,
                                        style = MaterialTheme.typography.titleLarge
                                    )
                                    RiskChip(result.level)
                                }
                                Text(
                                    when (result.level) {
                                        RiskLevel.SAFE -> strings.recSafe
                                        RiskLevel.LOW -> strings.recLow
                                        RiskLevel.MEDIUM -> strings.recMedium
                                        RiskLevel.HIGH -> strings.recHigh
                                        RiskLevel.CRITICAL -> strings.recCritical
                                    },
                                    style = MaterialTheme.typography.bodyMedium
                                )
                            }
                        }
                    }
                }
            }
            if (thinking) {
                item {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp))
                        Text("…", style = MaterialTheme.typography.bodyLarge)
                    }
                }
            }
        }

        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedTextField(
                value = input,
                onValueChange = { input = it },
                placeholder = { Text(strings.assistantHint) },
                shape = RoundedCornerShape(50),
                modifier = Modifier.weight(1f)
            )
            Button(
                onClick = {
                    viewModel.askAssistant(input)
                    input = ""
                },
                enabled = input.isNotBlank(),
                shape = CircleShape
            ) { Text(strings.assistantSend) }
        }
        Text(
            strings.assistantDisclaimer,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.align(Alignment.CenterHorizontally)
        )
    }
}

private fun assistantReplyText(strings: UiStrings, topic: AssistantEngine.Topic?): String =
    when (topic) {
        AssistantEngine.Topic.GREETING -> strings.replyGreeting
        AssistantEngine.Topic.BANKING_BARIDIMOB -> strings.replyBaridimob
        AssistantEngine.Topic.EDAHABIA_CARD -> strings.replyEdahabia
        AssistantEngine.Topic.OTP_AND_CODES -> strings.replyOtp
        AssistantEngine.Topic.OVERLAY_ATTACK -> strings.replyOverlay
        AssistantEngine.Topic.ROOT_AND_DEVICE_TRUST -> strings.replyRoot
        AssistantEngine.Topic.PERMISSIONS -> strings.replyPermissions
        AssistantEngine.Topic.SCANNING -> strings.replyScanning
        AssistantEngine.Topic.PRIVACY -> strings.replyPrivacy
        AssistantEngine.Topic.MESSAGE_ANALYSIS, AssistantEngine.Topic.URL_ANALYSIS -> strings.replyResultIntro
        else -> strings.replyDefault
    }
