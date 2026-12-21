package com.becetti.mobileguard.data.work

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.becetti.mobileguard.BecettiGuardApp
import java.util.concurrent.TimeUnit

/**
 * Periodic (daily) sync of the optional verified threat-intelligence feed.
 *
 * Offline-first: every engine works without this worker. If no feed URL is
 * configured (default build), sync is a no-op success.
 */
class ThreatIntelSyncWorker(
    context: Context,
    params: WorkerParameters
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        val repository = (applicationContext as? BecettiGuardApp)?.repository
            ?: return Result.failure()
        return if (repository.syncThreatIntel()) Result.success() else Result.retry()
    }

    companion object {
        private const val UNIQUE_NAME = "becetti-threat-intel-sync"

        fun enqueuePeriodic(context: Context) {
            val request = PeriodicWorkRequestBuilder<ThreatIntelSyncWorker>(1, TimeUnit.DAYS)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                UNIQUE_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }
    }
}
