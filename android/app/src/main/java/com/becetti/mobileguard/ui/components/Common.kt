package com.becetti.mobileguard.ui.components

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.becetti.mobileguard.R
import com.becetti.mobileguard.core.model.AnalysisResult
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.ui.UiLanguage
import com.becetti.mobileguard.ui.UiStrings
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

/** Brand header shown on every screen: official icon + wordmark + tagline. */
@Composable
fun ShieldHeader(strings: UiStrings) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp)
    ) {
        Image(
            painter = painterResource(R.drawable.app_icon_source),
            contentDescription = "BECETTI MOBILE GUARD",
            modifier = Modifier.size(48.dp).clip(RoundedCornerShape(12.dp))
        )
        Column {
            Text(
                "BECETTI MOBILE GUARD",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.ExtraBold
            )
            Text(
                strings.tagline,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.primary
            )
        }
    }
}

/** Rounded card with a glowing cyan outline (premium cybersecurity look). */
@Composable
fun GuardCard(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.32f)),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 6.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            content()
        }
    }
}

/** Pill CTA with horizontal gradient (blue primary / red danger / green success). */
@Composable
fun GuardGradientButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    colors: List<Color> = listOf(Color(0xFF0B6FE0), Color(0xFF19B8FF))
) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .clip(CircleShape)
            .background(Brush.horizontalGradient(colors))
            .clickable { onClick() }
            .padding(vertical = 15.dp, horizontal = 18.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = Color.White,
            fontWeight = FontWeight.ExtraBold,
            style = MaterialTheme.typography.bodyLarge
        )
    }
}

enum class ShieldBadgeMode { CHECK, CROSS, BOLT }

/**
 * Glowing shield emblem drawn with Canvas (matches the reference artwork):
 * neon outline, translucent fill, check / cross / lightning symbol.
 */
@Composable
fun ShieldBadge(
    modifier: Modifier = Modifier.size(140.dp),
    mode: ShieldBadgeMode = ShieldBadgeMode.CHECK,
    shieldColor: Color = Color(0xFF19B8FF),
    symbolColor: Color = Color(0xFF35D435)
) {
    Canvas(modifier = modifier) {
        val sx = size.width / 100f
        val sy = size.height / 100f
        val shield = Path().apply {
            moveTo(50f, 4f)
            cubicTo(61f, 11f, 77f, 18f, 92f, 20f)
            lineTo(92f, 47f)
            cubicTo(92f, 71f, 75f, 88f, 50f, 96f)
            cubicTo(25f, 88f, 8f, 71f, 8f, 47f)
            lineTo(8f, 20f)
            cubicTo(23f, 18f, 39f, 11f, 50f, 4f)
            close()
        }
        withTransform({ scale(sx, sy) }) {
            drawPath(shield, color = shieldColor.copy(alpha = 0.16f), style = Fill)
            drawPath(shield, color = shieldColor.copy(alpha = 0.30f), style = Stroke(width = 8f))
            drawPath(shield, color = shieldColor, style = Stroke(width = 3.5f))
            when (mode) {
                ShieldBadgeMode.CHECK -> {
                    val check = Path().apply {
                        moveTo(33f, 52f)
                        lineTo(45f, 65f)
                        lineTo(68f, 37f)
                    }
                    drawPath(
                        check, color = symbolColor,
                        style = Stroke(width = 8f, cap = StrokeCap.Round)
                    )
                }
                ShieldBadgeMode.CROSS -> {
                    drawLine(symbolColor, Offset(36f, 36f), Offset(64f, 64f), strokeWidth = 9f, cap = StrokeCap.Round)
                    drawLine(symbolColor, Offset(64f, 36f), Offset(36f, 64f), strokeWidth = 9f, cap = StrokeCap.Round)
                }
                ShieldBadgeMode.BOLT -> {
                    val bolt = Path().apply {
                        moveTo(55f, 20f)
                        lineTo(33f, 55f)
                        lineTo(47f, 55f)
                        lineTo(41f, 80f)
                        lineTo(68f, 43f)
                        lineTo(53f, 43f)
                        lineTo(63f, 20f)
                        close()
                    }
                    drawPath(bolt, color = symbolColor, style = Fill)
                }
            }
        }
    }
}

/** Circular risk-score dial with the numeric score in the centre. */
@Composable
fun ScoreBar(score: Int, level: RiskLevel) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.size(132.dp)) {
            Canvas(modifier = Modifier.size(132.dp)) {
                drawArc(
                    color = riskColor(level).copy(alpha = 0.22f),
                    startAngle = 0f, sweepAngle = 360f, useCenter = false,
                    style = Stroke(width = 12.dp.toPx(), cap = StrokeCap.Round)
                )
                drawArc(
                    color = riskColor(level),
                    startAngle = -90f, sweepAngle = 360f * (score.coerceIn(0, 100) / 100f),
                    useCenter = false,
                    style = Stroke(width = 12.dp.toPx(), cap = StrokeCap.Round)
                )
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    text = "$score",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.ExtraBold,
                    color = riskColor(level)
                )
                Text(
                    text = "/ 100",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        RiskChip(level)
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
