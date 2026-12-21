package com.becetti.mobileguard.data.device

import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import com.becetti.mobileguard.core.model.InstalledAppData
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
            overlayCapablePackages = overlayCapablePackages()
        )
    }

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
    val overlayCapablePackages: List<String> = emptyList()
)
