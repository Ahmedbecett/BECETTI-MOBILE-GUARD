package com.becetti.mobileguard.ui.components

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.becetti.mobileguard.core.model.AnalysisResult
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.ui.UiLanguage
import com.becetti.mobileguard.ui.signalLabel

fun riskColor(level: RiskLevel): Color = when (level) {
    RiskLevel.SAFE -> Color(0xFF35D435)
    RiskLevel.LOW -> Color(0xFFFFC53D)
    RiskLevel.MEDIUM -> Color(0xFFF76B15)
    RiskLevel.HIGH -> Color(0xFFE5484D)
    RiskLevel.CRITICAL -> Color(0xFFD1001F)
}

@Composable
fun RiskChip(level: RiskLevel) {
    val text = when (level) {
        RiskLevel.SAFE -> "SAFE"
        RiskLevel.LOW -> "LOW"
        RiskLevel.MEDIUM -> "MEDIUM"
        RiskLevel.HIGH -> "HIGH"
        RiskLevel.CRITICAL -> "CRITICAL"
    }
    Text(
        text = text,
        color = riskColor(level),
        style = MaterialTheme.typography.labelLarge,
        fontWeight = FontWeight.Bold
    )
}

@Composable
fun SectionTitle(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(vertical = 8.dp)
    )
}

@Composable
fun GuardCard(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            content()
        }
    }
}

@Composable
fun ScoreBar(score: Int, level: RiskLevel) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "$score / 100",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.ExtraBold,
                color = riskColor(level)
            )
            RiskChip(level)
        }
        LinearProgressIndicator(
            progress = { score.coerceIn(0, 100) / 100f },
            color = riskColor(level),
            modifier = Modifier.fillMaxWidth()
        )
    }
}

@Composable
fun SignalList(result: AnalysisResult, language: UiLanguage, emptyText: String, whyTitle: String) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        SectionTitle(whyTitle)
        if (result.signals.isEmpty()) {
            Text(emptyText, style = MaterialTheme.typography.bodyMedium)
        } else {
            result.signals.forEach { signal ->
                val sign = if (signal.weight >= 0) "+" else ""
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "$sign${signal.weight}",
                        color = if (signal.weight >= 0) riskColor(RiskLevel.HIGH) else riskColor(RiskLevel.SAFE),
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        text = signalLabel(language, signal.key) +
                            if (signal.evidence.isNotBlank()) " — ${signal.evidence}" else "",
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }
    }
}

/** Supported, user-confirmed defence intents (Android's own flows only). */
object GuardIntents {

    fun openAppDetails(context: Context, packageName: String) {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:$packageName")
        )
        context.startActivity(intent)
    }

    fun openUninstall(context: Context, packageName: String) {
        val intent = Intent(Intent.ACTION_DELETE, Uri.parse("package:$packageName"))
        context.startActivity(intent)
    }

    fun openAccessibilitySettings(context: Context) {
        context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
    }

    fun openSecuritySettings(context: Context) {
        context.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))
    }

    fun shareText(context: Context, subject: String, body: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, subject)
            putExtra(Intent.EXTRA_TEXT, body)
        }
        context.startActivity(Intent.createChooser(intent, subject))
    }
}
