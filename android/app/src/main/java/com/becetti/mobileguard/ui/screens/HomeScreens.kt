package com.becetti.mobileguard.ui.screens

import androidx.compose.runtime.getValue

import androidx.lifecycle.compose.collectAsStateWithLifecycle

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.becetti.mobileguard.R
import com.becetti.mobileguard.core.engine.OfficialRegistry
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.ui.GuardViewModel
import com.becetti.mobileguard.ui.UiStrings
import com.becetti.mobileguard.ui.components.GuardCard
import com.becetti.mobileguard.ui.components.SectionTitle
import com.becetti.mobileguard.ui.components.riskColor

@Composable
fun DashboardScreen(
    strings: UiStrings,
    viewModel: GuardViewModel,
    onNavigate: (String) -> Unit
) {
    val incidents by viewModel.incidents.collectAsStateWithLifecycle()
    val openCount = viewModel.openIncidentCount(incidents)
    val worst = viewModel.worstOpenLevel(incidents)

    val (title, body, color) = when {
        worst >= RiskLevel.HIGH -> Triple(strings.statusDangerTitle, strings.statusDangerBody, riskColor(RiskLevel.CRITICAL))
        openCount > 0 -> Triple(strings.statusAttentionTitle, strings.statusAttentionBody, riskColor(RiskLevel.MEDIUM))
        else -> Triple(strings.statusProtectedTitle, strings.statusProtectedBody, riskColor(RiskLevel.SAFE))
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Image(
                painter = painterResource(R.drawable.app_icon_source),
                contentDescription = "BECETTI MOBILE GUARD",
                modifier = Modifier.size(64.dp).clip(RoundedCornerShape(16.dp))
            )
            Column {
                Text(
                    "BECETTI MOBILE GUARD",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.ExtraBold
                )
                Text(strings.tagline, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
            }
        }

        val protectionIndex = 100 - (incidents
            .filter { it.status == "DETECTED" || it.status == "ACTION_GUIDED" }
            .maxOfOrNull { it.score } ?: 0)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(
                    Brush.horizontalGradient(
                        listOf(color.copy(alpha = 0.85f), BecettiNavyLightForHero())
                    )
                )
                .padding(20.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold, color = androidx.compose.ui.graphics.Color.White)
                    Spacer(Modifier.height(8.dp))
                    Text(body, style = MaterialTheme.typography.bodyMedium, color = androidx.compose.ui.graphics.Color.White)
                    Spacer(Modifier.height(12.dp))
                    Text("${strings.openIncidents}: $openCount", fontWeight = FontWeight.Bold, color = androidx.compose.ui.graphics.Color.White, style = MaterialTheme.typography.bodyLarge)
                    Spacer(Modifier.height(12.dp))
                    Button(onClick = { onNavigate("defense") }) { Text(strings.actDefenseCenter) }
                }
                Box(contentAlignment = Alignment.Center, modifier = Modifier.size(108.dp)) {
                    Canvas(modifier = Modifier.size(108.dp)) {
                        drawArc(color = androidx.compose.ui.graphics.Color.White.copy(alpha = 0.25f), startAngle = 0f, sweepAngle = 360f, useCenter = false, style = Stroke(width = 11.dp.toPx(), cap = StrokeCap.Round))
                        drawArc(color = androidx.compose.ui.graphics.Color.White, startAngle = -90f, sweepAngle = 360f * (protectionIndex / 100f), useCenter = false, style = Stroke(width = 11.dp.toPx(), cap = StrokeCap.Round))
                    }
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text("$protectionIndex", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.ExtraBold, color = androidx.compose.ui.graphics.Color.White)
                        Text(strings.protectionIndexLabel, style = MaterialTheme.typography.bodySmall, color = androidx.compose.ui.graphics.Color.White)
                    }
                }
            }
        }

        SectionTitle(strings.quickActions)

        val actions: List<Pair<String, String>> = listOf(
            strings.actCheckMessage to "analyze_sms",
            strings.actCheckUrl to "analyze_url",
            strings.actBankingShield to "banking",
            strings.actAppScan to "scan",
            strings.actDefenseCenter to "defense",
            strings.actEmergency to "emergency",
            strings.actPermissions to "permissions",
            strings.actNetwork to "network",
            strings.actReports to "reports",
            strings.actPrivacy to "settings"
        )
        actions.chunked(2).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
                row.forEach { (label, route) ->
                    OutlinedButton(
                        onClick = { onNavigate(route) },
                        modifier = Modifier.weight(1f).height(72.dp)
                    ) {
                        Text(label, style = MaterialTheme.typography.bodyMedium)
                    }
                }
                if (row.size == 1) Spacer(Modifier.weight(1f))
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
fun BankingShieldScreen(
    strings: UiStrings,
    onAnalyzeMessage: () -> Unit,
    onAnalyzeUrl: () -> Unit,
    onEmergency: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Image(
                painter = painterResource(R.drawable.app_icon_source),
                contentDescription = null,
                modifier = Modifier.size(56.dp).clip(RoundedCornerShape(14.dp))
            )
            Column {
                Text(strings.bankingTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
                Text(strings.bankingSubtitle, style = MaterialTheme.typography.bodyMedium)
            }
        }

        GuardCard {
            Text(
                strings.neverShareTitle,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = riskColor(RiskLevel.CRITICAL)
            )
            Spacer(Modifier.height(6.dp))
            Text(strings.neverShareBody, style = MaterialTheme.typography.bodyMedium)
        }

        GuardCard {
            SectionTitle(strings.officialChannelsTitle)
            Text(strings.officialChannelsBody, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(10.dp))
            Text("✓ ${OfficialRegistry.OFFICIAL_DOMAIN_SUFFIXES.joinToString(", ")}", fontWeight = FontWeight.Bold)
            OfficialRegistry.OFFICIAL_PACKAGES.forEach { (pkg, name) ->
                Text("✓ $name — $pkg", style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.height(6.dp))
            Text(
                "Algérie Poste — 1530 (official support) • baridimob.rec@poste.dz",
                style = MaterialTheme.typography.bodySmall
            )
        }

        GuardCard {
            Text(strings.emergencyCardTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(6.dp))
            Text(strings.emergencyCardBody, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(10.dp))
            Button(onClick = onEmergency, modifier = Modifier.fillMaxWidth()) { Text(strings.actEmergency) }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
            Button(onClick = onAnalyzeMessage, modifier = Modifier.weight(1f)) { Text(strings.actCheckMessage) }
            Button(onClick = onAnalyzeUrl, modifier = Modifier.weight(1f)) { Text(strings.actCheckUrl) }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
fun NetworkProtectionScreen(strings: UiStrings, viewModel: GuardViewModel) {
    val blocklist by viewModel.localBlocklist.collectAsStateWithLifecycle()
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(strings.networkTitle, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.ExtraBold)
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
            SectionTitle("Phase 9 — Local VPN / DNS")
            Text(strings.networkPhaseNote, style = MaterialTheme.typography.bodyMedium)
        }
        Spacer(Modifier.height(24.dp))
    }
}


@Composable
private fun BecettiNavyLightForHero() = androidx.compose.ui.graphics.Color(0xFF0A2A52)
