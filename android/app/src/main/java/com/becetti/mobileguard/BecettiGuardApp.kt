package com.becetti.mobileguard

import android.app.Application
import androidx.room.Room
import com.becetti.mobileguard.data.device.DeviceScanner
import com.becetti.mobileguard.data.local.GuardDatabase
import com.becetti.mobileguard.data.repository.GuardRepository
import com.becetti.mobileguard.service.GuardAccessibilityService
import com.becetti.mobileguard.service.vpn.FirewallController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Manual application graph (no DI framework on purpose: fewer moving parts
 * for a security-sensitive v1.0, trivially reviewable wiring).
 */
class BecettiGuardApp : Application() {

    lateinit var repository: GuardRepository
        private set

    lateinit var firewallController: FirewallController
        private set

    override fun onCreate() {
        super.onCreate()
        val database = Room.databaseBuilder(
            applicationContext,
            GuardDatabase::class.java,
            "becetti_guard.db"
        )
            // No destructive migrations in production: this v1 schema is
            // intentionally additive-friendly; bump version with a real
            // Migration when the schema changes.
            .fallbackToDestructiveMigrationOnDowngrade()
            .build()

        repository = GuardRepository(
            database = database,
            scanner = DeviceScanner(applicationContext)
        )

        // Local VPN firewall (started explicitly by the user from the
        // Network Protection screen; never auto-started silently).
        firewallController = FirewallController(
            context = applicationContext,
            repository = repository
        )

        // Mirror the verified domain blocklist into plain SharedPreferences
        // so the (opt-in) AccessibilityService Link Guard can consult it
        // without opening Room on the accessibility callback thread.
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                repository.verifiedDomains.collect { domains ->
                    getSharedPreferences(
                        GuardAccessibilityService.PREFS_NAME,
                        MODE_PRIVATE
                    ).edit()
                        .putStringSet(
                            GuardAccessibilityService.KEY_KNOWN_DOMAINS,
                            domains.toSet()
                        )
                        .apply()
                }
            } catch (e: Exception) {
                // Mirroring is best-effort; Link Guard still runs its
                // offline heuristic analysis with an empty known set.
            }
        }

        // Daily verified-intel sync (no-op offline / feed not configured).
        try {
            com.becetti.mobileguard.data.work.ThreatIntelSyncWorker.enqueuePeriodic(applicationContext)
        } catch (e: Exception) {
            // WorkManager scheduling must never block app startup.
        }
    }
}
