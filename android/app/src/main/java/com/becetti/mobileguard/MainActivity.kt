package com.becetti.mobileguard

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.becetti.mobileguard.ui.GuardViewModel
import com.becetti.mobileguard.ui.UiStrings
import com.becetti.mobileguard.ui.rememberUiLanguage
import com.becetti.mobileguard.ui.screens.AnalyzeScreen
import com.becetti.mobileguard.ui.screens.AppScannerScreen
import com.becetti.mobileguard.ui.screens.BankingShieldScreen
import com.becetti.mobileguard.ui.screens.DashboardScreen
import com.becetti.mobileguard.ui.screens.DefenseCenterScreen
import com.becetti.mobileguard.ui.screens.EmergencyScreen
import com.becetti.mobileguard.ui.screens.EdahabiaScreen
import com.becetti.mobileguard.ui.screens.NetworkProtectionScreen
import com.becetti.mobileguard.ui.screens.QuickScanScreen
import com.becetti.mobileguard.ui.screens.AssistantScreen
import com.becetti.mobileguard.ui.screens.PermissionAuditorScreen
import com.becetti.mobileguard.ui.screens.ReportsScreen
import com.becetti.mobileguard.ui.screens.SettingsScreen
import com.becetti.mobileguard.ui.stringsFor
import com.becetti.mobileguard.ui.theme.BecettiGuardTheme
import kotlinx.coroutines.delay

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Never allow screenshots / screen recording of the guard itself:
        // incident previews and flagged-app lists stay on this device.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val app = application as BecettiGuardApp
        val repository = app.repository
        setContent {
            val viewModel: GuardViewModel = viewModel(
                factory = GuardViewModel.Factory(repository, app.firewallController, app)
            )
            BecettiRoot(viewModel)
        }
    }
}

@Composable
private fun BecettiRoot(viewModel: GuardViewModel) {
    val themeMode by viewModel.themeMode.collectAsStateWithLifecycle()
    // Keep the firewall's persistent notification in the UI language.
    val language = rememberUiLanguage()
    LaunchedEffect(language) {
        val s = stringsFor(language)
        viewModel.setFirewallNotificationStrings(s.firewallNotifTitle, s.firewallNotifText)
    }
    BecettiGuardTheme(mode = themeMode) {
        var showSplash by remember { mutableStateOf(true) }
        if (showSplash) {
            SplashScreen(onFinished = { showSplash = false })
        } else {
            MainScaffold(viewModel)
        }
    }
}

@Composable
private fun SplashScreen(onFinished: () -> Unit) {
    val language = rememberUiLanguage()
    val strings = stringsFor(language)
    LaunchedEffect(Unit) {
        delay(1_600)
        onFinished()
    }
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(Color(0xFF04152E), Color(0xFF0A2A52), Color(0xFF04152E))
                )
            ),
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(14.dp),
            modifier = Modifier.padding(24.dp)
        ) {
            Image(
                painter = painterResource(R.drawable.app_icon_source),
                contentDescription = "BECETTI MOBILE GUARD",
                modifier = Modifier.size(220.dp).clip(RoundedCornerShape(36.dp))
            )
            Text(
                "BECETTI MOBILE GUARD",
                color = Color.White,
                fontSize = 24.sp,
                fontWeight = FontWeight.ExtraBold
            )
            Text(strings.splashSubtitle, color = Color(0xFF19B8FF), fontSize = 15.sp)
            Text(strings.tagline, color = Color.White, fontSize = 13.sp)
            CircularProgressIndicator(color = Color(0xFF35D435))
            Text(strings.loadingText, color = Color(0xFFB9D4F2), fontSize = 12.sp)
        }
    }
}

private data class BottomDestination(
    val route: String,
    val label: (UiStrings) -> String,
    /** Emoji glyph used as the bar icon (no extra icon dependency). */
    val icon: String
)

@Composable
private fun MainScaffold(viewModel: GuardViewModel) {
    val language = rememberUiLanguage()
    val strings = stringsFor(language)
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route

    val destinations = listOf(
        BottomDestination("dashboard", { it.navDashboard }, "🏠"),
        BottomDestination("banking", { it.navBanking }, "🏦"),
        BottomDestination("analyze", { it.navAnalyze }, "🔍"),
        BottomDestination("scan", { it.navScan }, "📱"),
        BottomDestination("defense", { it.navDefense }, "🛡️")
    )

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                destinations.forEach { destination ->
                    NavigationBarItem(
                        selected = currentRoute == destination.route ||
                            (destination.route == "analyze" && currentRoute?.startsWith("analyze") == true) ||
                            (destination.route == "scan" && (currentRoute == "permissions")),
                        onClick = {
                            navController.navigate(destination.route) {
                                popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        icon = { Text(destination.icon, fontSize = 20.sp) },
                        label = { Text(destination.label(strings)) }
                    )
                }
            }
        }
    ) { padding ->
        val bgBrush = Brush.verticalGradient(
            listOf(
                MaterialTheme.colorScheme.background,
                MaterialTheme.colorScheme.surface.copy(alpha = 0.55f),
                MaterialTheme.colorScheme.background
            )
        )
        Box(modifier = Modifier.fillMaxSize().background(bgBrush).padding(padding)) {
        NavHost(
            navController = navController,
            startDestination = "dashboard",
            modifier = Modifier.fillMaxSize()
        ) {
            composable("dashboard") {
                DashboardScreen(strings, viewModel) { route -> navController.navigate(route) }
            }
            composable("banking") {
                BankingShieldScreen(
                    strings,
                    viewModel,
                    onAnalyzeMessage = { navController.navigate("analyze_sms") },
                    onAnalyzeUrl = { navController.navigate("analyze_url") },
                    onEmergency = { navController.navigate("emergency") },
                    onEdahabia = { navController.navigate("edahabia") }
                )
            }
            composable("analyze") { AnalyzeScreen(strings, language, viewModel, initialTab = "sms", onEmergency = { navController.navigate("emergency") }) }
            composable("analyze_sms") { AnalyzeScreen(strings, language, viewModel, initialTab = "sms", onEmergency = { navController.navigate("emergency") }) }
            composable("analyze_url") { AnalyzeScreen(strings, language, viewModel, initialTab = "url", onEmergency = { navController.navigate("emergency") }) }
            composable("scan") { AppScannerScreen(strings, language, viewModel) }
            composable("permissions") { PermissionAuditorScreen(strings, language, viewModel) }
            composable("defense") { DefenseCenterScreen(strings, language, viewModel) }
            composable("emergency") { EmergencyScreen(strings, viewModel) }
            composable("reports") { ReportsScreen(strings, viewModel) }
            composable("network") { NetworkProtectionScreen(strings, viewModel) }
            composable("settings") { SettingsScreen(strings, viewModel) }
            composable("quickscan") {
                QuickScanScreen(
                    strings, viewModel,
                    onOpenDefense = { navController.navigate("defense") },
                    onOpenScan = { navController.navigate("scan") }
                )
            }
            composable("edahabia") {
                EdahabiaScreen(
                    strings, viewModel,
                    onAnalyzeMessage = { navController.navigate("analyze_sms") },
                    onAnalyzeUrl = { navController.navigate("analyze_url") },
                    onEmergency = { navController.navigate("emergency") }
                )
            }
            composable("assistant") { AssistantScreen(strings, viewModel) }
        }
        }
    }
}

