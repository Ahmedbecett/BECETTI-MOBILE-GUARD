package com.becetti.mobileguard.service.vpn

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import com.becetti.mobileguard.core.engine.FirewallRules
import com.becetti.mobileguard.data.repository.GuardRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Owns the local VPN firewall configuration and live statistics.
 *
 * The actual packet handling runs in [FirewallVpnService]; this controller
 * (created once by the Application) holds the [FirewallRules], the per-app
 * blocklist (package names -> UIDs), block-event history and counters, and
 * forwards block decisions to the repository for incident logging.
 *
 * Notification strings are injected by the Application (localised by the
 * UI layer) so the service never depends on Compose string state.
 */
class FirewallController(
    context: Context,
    private val repository: GuardRepository,
    private val ioScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
) {
    private val appContext: Context = context.applicationContext

    val rules: FirewallRules = FirewallRules()

    private val _stats = MutableStateFlow(FirewallStats())
    val stats: StateFlow<FirewallStats> = _stats.asStateFlow()

    private val _recentBlocks = MutableStateFlow<List<BlockEvent>>(emptyList())
    val recentBlocks: StateFlow<List<BlockEvent>> = _recentBlocks.asStateFlow()

    @Volatile
    private var blockedUids: Set<Int> = emptySet()

    @Volatile
    private var uidLabels: Map<Int, String> = emptyMap()

    /** Localised notification title set from MainActivity. */
    @Volatile
    var notificationTitle: String = "BECETTI Firewall active"

    @Volatile
    var notificationText: String = "On-device filtering is protecting your connection"

    init {
        // Keep rules in sync with the verified domain list (server feed +
        // user-confirmed local blocks). Official domains are hard-exempted
        // inside FirewallRules itself.
        ioScope.launch {
            repository.verifiedDomains.collect { domains ->
                rules.updateDomains(domains.toSet())
            }
        }
    }

    // ------------------------------------------------------------------
    // Lifecycle helpers
    // ------------------------------------------------------------------

    /**
     * @return an intent the UI must launch (system VPN consent) when the
     * required permission has not been granted yet, or null when granted.
     */
    fun prepareIntent(): Intent? = VpnService.prepare(appContext)

    /** True when the user has already granted VPN consent at least once. */
    fun hasPermission(): Boolean = VpnService.prepare(appContext) == null

    /**
     * Starts the firewall service. Caller must have ensured consent via
     * [prepareIntent]. Returns false when consent is still missing.
     */
    fun start(): Boolean {
        if (!hasPermission()) return false
        FirewallVpnService.start(appContext)
        return true
    }

    fun stop() {
        FirewallVpnService.stop(appContext)
    }

    // ------------------------------------------------------------------
    // Per-app blocking
    // ------------------------------------------------------------------

    /** Replaces the per-app internet blocklist (package names). */
    fun setBlockedPackages(packages: Set<String>) {
        ioScope.launch {
            val pm: PackageManager = appContext.packageManager
            val resolved = mutableMapOf<Int, String>()
            for (pkg in packages) {
                val uids = try {
                    pm.getApplicationInfo(pkg, 0).uid
                } catch (e: Exception) {
                    continue
                }
                resolved[uids] = pkg
            }
            blockedUids = resolved.keys.toSet()
            uidLabels = resolved
        }
    }

    fun isUidBlocked(uid: Int): Boolean = uid >= 0 && uid in blockedUids

    fun packageForUid(uid: Int): String? {
        if (uid < 0) return null
        uidLabels[uid]?.let { return it }
        return runCatching {
            appContext.packageManager.getPackagesForUid(uid)?.firstOrNull()
        }.getOrNull()
    }

    // ------------------------------------------------------------------
    // Statistics & events (called from service threads)
    // ------------------------------------------------------------------

    internal fun setRunning(running: Boolean) {
        _stats.update { it.copy(running = running) }
    }

    internal fun addForwarded(count: Long, activeConnections: Int) {
        _stats.update {
            it.copy(
                packetsForwarded = it.packetsForwarded + count,
                activeConnections = activeConnections
            )
        }
    }

    private val lastLoggedByKey = mutableMapOf<String, Long>()

    internal fun onBlockEvent(event: BlockEvent) {
        _stats.update { current ->
            when (event.kind) {
                BlockKind.DNS_DOMAIN -> current.copy(
                    dnsQueriesBlocked = current.dnsQueriesBlocked + 1,
                    lastEventAtMillis = event.atMillis,
                    lastBlockedHost = event.host
                )
                BlockKind.DESTINATION_IP -> current.copy(
                    ipBlocked = current.ipBlocked + 1,
                    lastEventAtMillis = event.atMillis,
                    lastBlockedHost = event.host ?: event.destinationIp
                )
                BlockKind.APP_BLOCKED -> current.copy(
                    appBlocked = current.appBlocked + 1,
                    lastEventAtMillis = event.atMillis,
                    lastBlockedHost = event.packageName ?: event.host
                )
            }
        }
        _recentBlocks.update { current ->
            (listOf(event) + current).take(MAX_RECENT_BLOCKS)
        }
        // Log at most one incident per (kind, host) per minute to avoid
        // flooding the incident store during reconnect storms.
        val key = "${event.kind}:${event.host ?: event.destinationIp ?: event.packageName}"
        val now = event.atMillis
        val shouldLog = synchronized(lastLoggedByKey) {
            val last = lastLoggedByKey[key] ?: 0L
            if (now - last >= LOG_DEDUPE_WINDOW_MS) {
                lastLoggedByKey[key] = now
                true
            } else {
                false
            }
        }
        if (shouldLog) {
            ioScope.launch { repository.logFirewallBlock(event) }
        }
    }

    companion object {
        private const val MAX_RECENT_BLOCKS = 25
        private const val LOG_DEDUPE_WINDOW_MS = 60_000L
    }
}

