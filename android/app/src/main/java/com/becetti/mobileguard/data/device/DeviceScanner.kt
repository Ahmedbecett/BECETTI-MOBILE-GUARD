package com.becetti.mobileguard.data.device

import android.app.ActivityManager
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.usage.UsageStatsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import com.becetti.mobileguard.core.engine.IntegrityChecker
import com.becetti.mobileguard.core.engine.NetworkInspector
import com.becetti.mobileguard.core.engine.OfficialRegistry
import com.becetti.mobileguard.core.engine.RemoteAccessDetector
import com.becetti.mobileguard.core.model.InstalledAppData
import java.io.File
import java.security.MessageDigest

/**
 * Android-side data collection for the pure-Kotlin engines.
 *
 * Reads only what Android exposes to a normal app with the declared
 * permissions (installed-packages visibility). It never requests SMS
 * access, never inspects message content, and never touches banking apps'
 * data.
 */
class DeviceScanner(private val context: Context) {

    private val packageManager: PackageManager
        get() = context.packageManager

    /** Enabled accessibility services, grouped by package (actually enabled ones). */
    fun accessibilityEnabledPackages(): Set<String> =
        parseEnabledComponents(
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        ).map { it.first }.toSet()

    fun notificationListenerPackages(): Set<String> =
        parseEnabledComponents(
            Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners")
        ).map { it.first }.toSet()

    fun deviceAdminPackages(): Set<String> {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            ?: return emptySet()
        return try {
            @Suppress("DEPRECATION")
            dpm.getActiveAdmins()?.map { it.packageName }?.toSet() ?: emptySet()
        } catch (e: Exception) {
            emptySet()
        }
    }

    private fun parseEnabledComponents(setting: String?): List<Pair<String, String>> {
        if (setting.isNullOrBlank()) return emptyList()
        return setting.split(':').mapNotNull { flat ->
            val separator = flat.indexOf('/')
            if (separator <= 0) null else flat.substring(0, separator) to flat.substring(separator + 1)
        }
    }

    /** Full installed-app inventory mapped to the engine's pure model.
     *  [onProgress] reports (done,total) after each app - real progress. */
    fun scanInstalledApps(onProgress: (done: Int, total: Int) -> Unit = { _, _ -> }): List<InstalledAppData> {
        @Suppress("DEPRECATION")
        val packages: List<PackageInfo> = packageManager.getInstalledPackages(
            PackageManager.GET_PERMISSIONS or
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    PackageManager.GET_SIGNING_CERTIFICATES
                } else {
                    @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES
                }
        )

        val accessibilityPkgs = accessibilityEnabledPackages()
        val notificationPkgs = notificationListenerPackages()
        val adminPkgs = deviceAdminPackages()

        val results = mutableListOf<InstalledAppData>()
        packages.forEachIndexed { index, info ->
            onProgress(index + 1, packages.size)
            val appInfo: ApplicationInfo = info.applicationInfo ?: return@forEachIndexed
            InstalledAppData(
                packageName = info.packageName,
                label = appInfo.loadLabel(packageManager).toString(),
                permissions = info.requestedPermissions?.toSet() ?: emptySet(),
                isSystemApp = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                installerPackage = installerPackage(info.packageName),
                signingCertSha256 = signingCertSha256(info),
                hasAccessibilityService = accessibilityPkgs.contains(info.packageName),
                isDeviceAdmin = adminPkgs.contains(info.packageName),
                isNotificationListener = notificationPkgs.contains(info.packageName),
                targetSdk = appInfo.targetSdkVersion,
                canDrawOverlays = canDrawOverlays(info.packageName, appInfo.uid)
            )?.let { results.add(it) }
        }
        return results
    }

    private fun installerPackage(packageName: String): String? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            packageManager.getInstallSourceInfo(packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstallerPackageName(packageName)
        }
    } catch (e: Exception) {
        null
    }

    private fun signingCertSha256(info: PackageInfo): String? {
        val signatures = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION") info.signatures
            }
        } catch (e: Exception) {
            null
        } ?: return null
        val first = signatures.firstOrNull() ?: return null
        val digest = MessageDigest.getInstance("SHA-256").digest(first.toByteArray())
        return digest.joinToString("") { "%02X".format(it) }
    }


    /** True when the app currently holds the draw-over-other-apps grant. */
    fun canDrawOverlays(packageName: String, uid: Int): Boolean {
        val ops = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
            ?: return false
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ops.unsafeCheckOpNoThrow(
                    AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, packageName
                ) == AppOpsManager.MODE_ALLOWED
            } else {
                @Suppress("DEPRECATION")
                ops.checkOpNoThrow(
                    AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, packageName
                ) == AppOpsManager.MODE_ALLOWED
            }
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Heuristic root indicators (su binaries + test-keys build). Presence of
     * several indicators means banking apps may refuse to run and the device
     * must be treated as untrusted - this is detection, never exploitation.
     */
    fun possiblyRooted(): Boolean {
        val suPaths = listOf(
            "/system/app/Superuser.apk", "/sbin/su", "/system/bin/su",
            "/system/xbin/su", "/data/local/xbin/su", "/data/local/bin/su",
            "/system/sd/xbin/su", "/system/bin/failsafe/su", "/data/local/su",
            "/su/bin/su"
        )
        val suFound = suPaths.any { java.io.File(it).exists() }
        val testKeys = Build.TAGS?.contains("test-keys") == true
        return suFound || testKeys
    }

    private fun overlayCapablePackages(): List<String> = try {
        packageManager.getInstalledApplications(0)
            .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
            .filter { canDrawOverlays(it.packageName, it.uid) }
            .map { it.packageName }
    } catch (e: Exception) {
        emptyList()
    }

    /** Persists HIGH/CRITICAL packages for the real-time overlay guard. */
    fun saveFlaggedPackages(packages: Set<String>) {
        context.getSharedPreferences(
            com.becetti.mobileguard.service.GuardAccessibilityService.PREFS_NAME,
            Context.MODE_PRIVATE
        ).edit()
            .putStringSet(
                com.becetti.mobileguard.service.GuardAccessibilityService.KEY_FLAGGED_PACKAGES,
                packages
            )
            .apply()
    }

    /** Lightweight device security posture for the dashboard/emergency flow. */
    fun devicePosture(): DevicePosture {
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val adbEnabled = try {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.ADB_ENABLED,
                0
            ) == 1
        } catch (e: Exception) {
            false
        }
        return DevicePosture(
            screenLockSet = keyguard?.isDeviceSecure == true,
            adbEnabled = adbEnabled,
            accessibilityPackages = accessibilityEnabledPackages().toList(),
            deviceAdminPackages = deviceAdminPackages().toList(),
            notificationListenerPackages = notificationListenerPackages().toList(),
            possiblyRooted = possiblyRooted(),
            overlayCapablePackages = overlayCapablePackages(),
            untrustedUserCaCount = userCaStoreCount(),
            mitmToolPackages = mitmToolPackagesInstalled(),
            developerOptionsEnabled = developerOptionsEnabled(),
            vpnActive = isVpnActive()
        )
    }

    /**
     * Number of user-installed CA certificates visible in the device's
     * user CA store. On a stock non-rooted device this directory is not
     * readable by apps, so -1 ("unknown") is the normal answer; a readable
     * count > 0 means custom CAs exist and TLS interception is possible.
     */
    fun userCaStoreCount(): Int {
        // UserHandle.myUserId() is not public API; derive the user id
        // from our uid instead (PER_USER_RANGE = 100000).
        val userId = try {
            android.os.Process.myUid() / 100_000
        } catch (e: Exception) {
            0
        }
        val dir = File("/data/misc/user/$userId/cacerts-added")
        val files = try {
            dir.listFiles()
        } catch (e: Exception) {
            null
        }
        return files?.size ?: -1
    }

    /** Known packet-capture / TLS-interception tools present on the device. */
    fun mitmToolPackagesInstalled(): List<String> =
        NetworkInspector.KNOWN_MITM_PACKAGES.filter { isPackageInstalled(it) }

    fun developerOptionsEnabled(): Boolean = try {
        Settings.Global.getInt(
            context.contentResolver,
            Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
            0
        ) == 1
    } catch (e: Exception) {
        false
    }

    /** True when a VPN transport is currently the active network. */
    fun isVpnActive(): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                    ?: return false
                val network = cm.activeNetwork ?: return false
                val caps = cm.getNetworkCapabilities(network)
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            } else {
                // Pre-M: consent having been granted is the best proxy.
                VpnService.prepare(context) == null
            }
        } catch (e: Exception) {
            false
        }
    }

    /** True when the user granted Usage Access (special app access). */
    fun usageAccessGranted(): Boolean {
        val ops = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
            ?: return false
        val uid = android.os.Process.myUid()
        val pkg = context.packageName
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ops.unsafeCheckOpNoThrow(
                    AppOpsManager.OPSTR_GET_USAGE_STATS, uid, pkg
                ) == AppOpsManager.MODE_ALLOWED
            } else {
                @Suppress("DEPRECATION")
                ops.checkOpNoThrow(
                    AppOpsManager.OPSTR_GET_USAGE_STATS, uid, pkg
                ) == AppOpsManager.MODE_ALLOWED
            }
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Most recent foreground package from UsageStats events, or null when
     * Usage Access is not granted. Used by the Transaction Shield to know
     * whether the official banking app is currently in front.
     */
    fun foregroundPackageViaUsageStats(): String? {
        if (!usageAccessGranted()) return null
        val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
            ?: return null
        return try {
            val now = System.currentTimeMillis()
            val events = usm.queryEvents(now - 10 * 60 * 1000L, now) ?: return null
            val event = UsageStatsManager.UsageEvents.Event()
            var lastForeground: String? = null
            while (events.hasNextEvent()) {
                events.getNextEvent(event)
                if (event.eventType == UsageStatsManager.UsageEvents.Event.ACTIVITY_RESUMED) {
                    lastForeground = event.packageName
                }
            }
            lastForeground
        } catch (e: Exception) {
            null
        }
    }

    /** SHA-256 (uppercase hex) of a package's signing certificate, if readable. */
    fun certSha256ForPackage(packageName: String): String? {
        val info = try {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(
                packageName,
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    PackageManager.GET_SIGNING_CERTIFICATES
                } else {
                    PackageManager.GET_SIGNATURES
                }
            )
        } catch (e: Exception) {
            return null
        }
        return signingCertSha256(info)
    }

    /** On-device facts for every official banking package (integrity check). */
    fun officialAppsFacts(): List<IntegrityChecker.AppFacts> =
        OfficialRegistry.OFFICIAL_PACKAGES.entries.map { (pkg, name) ->
            val installed = isPackageInstalled(pkg)
            IntegrityChecker.AppFacts(
                packageName = pkg,
                serviceName = name,
                installed = installed,
                certSha256 = if (installed) certSha256ForPackage(pkg) else null,
                installerPackage = if (installed) installerPackage(pkg) else null
            )
        }

    /** Known remote-access tools: installed? running right now? */
    fun remoteAccessReport(): RemoteAccessDetector.Report {
        val installedKnown = RemoteAccessDetector.KNOWN_REMOTE_ACCESS_PACKAGES.keys
            .filter { isPackageInstalled(it) }
            .toSet()
        val running = try {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            am?.getRunningAppProcesses()
                ?.mapNotNull { it.processName }
                ?.toSet() ?: emptySet()
        } catch (e: Exception) {
            emptySet()
        }
        return RemoteAccessDetector.assess(installedKnown, running)
    }

    /** Current Wi-Fi/network snapshot for the pure [NetworkInspector]. */
    fun networkSnapshot(): NetworkInspector.NetworkSnapshot {
        var gateway: String? = null
        var dnsServers: List<String> = emptyList()
        var ssid: String? = null
        var wifiEncryption: String? = null
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val network = cm?.activeNetwork
            val props = network?.let { cm.getLinkProperties(it) }
            dnsServers = props?.dnsServers?.mapNotNull { it.hostAddress } ?: emptyList()
            gateway = props?.routes?.firstOrNull { it.isDefaultRoute }?.gateway?.hostAddress
        } catch (e: Exception) {
            // snapshot fields simply stay unknown
        }
        try {
            val wm = context.applicationContext
                .getSystemService(Context.WIFI_SERVICE) as? WifiManager
            @Suppress("DEPRECATION")
            val info = wm?.connectionInfo
            if (info != null) {
                if (gateway == null) {
                    @Suppress("DEPRECATION")
                    val gw = wm.dhcpInfo?.gateway ?: 0
                    val dotted = intToIpLittleEndian(gw)
                    if (dotted != "0.0.0.0") gateway = dotted
                }
                @Suppress("DEPRECATION")
                val rawSsid = info.ssid?.trim('"')
                if (!rawSsid.isNullOrEmpty() && rawSsid != "<unknown ssid>") ssid = rawSsid
                // Encryption type needs scan results, which Android gates
                // behind ACCESS_FINE_LOCATION. Best effort only.
                try {
                    val locationGranted = context.checkSelfPermission(
                        android.Manifest.permission.ACCESS_FINE_LOCATION
                    ) == PackageManager.PERMISSION_GRANTED
                    if (locationGranted && ssid != null) {
                        @Suppress("DEPRECATION")
                        val match = wm?.scanResults?.firstOrNull { it.SSID == ssid }
                        val caps = match?.capabilities
                        if (!caps.isNullOrEmpty()) {
                            wifiEncryption = NetworkInspector.classifyEncryption(caps)
                        }
                    }
                } catch (e: Exception) {
                    // scan results unavailable: encryption stays unknown
                }
            }
        } catch (e: Exception) {
            // SSID redaction without location permission is expected.
        }
        val arpEntries = try {
            NetworkInspector.parseArpTable(File("/proc/net/arp").readText())
        } catch (e: Exception) {
            emptyList()
        }
        return NetworkInspector.NetworkSnapshot(
            gatewayIp = gateway,
            arpEntries = arpEntries,
            dnsServers = dnsServers,
            ssid = ssid,
            capturedAtMillis = System.currentTimeMillis(),
            wifiEncryption = wifiEncryption
        )
    }

    fun assessNetwork(): NetworkInspector.NetworkReport =
        NetworkInspector.assess(networkSnapshot())

    private fun intToIpLittleEndian(value: Int): String =
        "${value and 0xFF}.${(value shr 8) and 0xFF}.${(value shr 16) and 0xFF}.${(value shr 24) and 0xFF}"

    fun isPackageInstalled(packageName: String): Boolean = try {
        packageManager.getPackageInfo(packageName, 0)
        true
    } catch (e: PackageManager.NameNotFoundException) {
        false
    }
}

data class DevicePosture(
    val screenLockSet: Boolean,
    val adbEnabled: Boolean,
    val accessibilityPackages: List<String>,
    val deviceAdminPackages: List<String>,
    val notificationListenerPackages: List<String>,
    /** Heuristic only (su binaries / test-keys build). */
    val possiblyRooted: Boolean = false,
    /** Non-system apps currently holding draw-over-apps permission. */
    val overlayCapablePackages: List<String> = emptyList(),
    /** Visible user CA certs; -1 = store not readable (normal w/o root). */
    val untrustedUserCaCount: Int = -1,
    /** Installed packet-capture / MITM tools (HttpCanary, PCAPdroid...). */
    val mitmToolPackages: List<String> = emptyList(),
    val developerOptionsEnabled: Boolean = false,
    /** A VPN transport is currently active (e.g. our firewall running). */
    val vpnActive: Boolean = false
)
