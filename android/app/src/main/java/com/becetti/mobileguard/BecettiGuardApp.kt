package com.becetti.mobileguard

import android.app.Application
import androidx.room.Room
import com.becetti.mobileguard.data.device.DeviceScanner
import com.becetti.mobileguard.data.local.GuardDatabase
import com.becetti.mobileguard.data.repository.GuardRepository

/**
 * Manual application graph (no DI framework on purpose: fewer moving parts
 * for a security-sensitive v1.0, trivially reviewable wiring).
 */
class BecettiGuardApp : Application() {

    lateinit var repository: GuardRepository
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

        // Daily verified-intel sync (no-op offline / feed not configured).
        try {
            com.becetti.mobileguard.data.work.ThreatIntelSyncWorker.enqueuePeriodic(applicationContext)
        } catch (e: Exception) {
            // WorkManager scheduling must never block app startup.
        }
    }
}
