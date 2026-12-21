package com.becetti.mobileguard.data.remote

import okhttp3.OkHttpClient
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.GET
import retrofit2.http.Header
import java.util.concurrent.TimeUnit

/**
 * Optional threat-intelligence feed (Phase 7, `backend/` in this repo).
 *
 * Everything works offline without it: the on-device engines ship with the
 * verified official registry and only *verified* feed entries (see
 * ThreatIntelDao) may influence scores. User-contributed reports always
 * land server-side as "pending" and are never auto-applied.
 *
 * Set the real base URL (HTTPS only, see network_security_config.xml)
 * before enabling sync. Empty default = feed disabled.
 */
object ThreatIntelConfig {
    const val BASE_URL: String = "" // e.g. "https://api.becettiguard.dz/"
    const val ENABLED: Boolean = BASE_URL.isNotBlank()
}

data class ThreatIntelResponse(
    val domains: List<RemoteThreatDomain> = emptyList(),
    val packages: List<RemoteThreatPackage> = emptyList()
)

data class RemoteThreatDomain(
    val domain: String,
    val category: String = "phishing",
    val verified: Boolean = false,
    val source: String = "feed"
)

data class RemoteThreatPackage(
    val packageName: String,
    val verified: Boolean = false,
    val source: String = "feed"
)

interface ThreatIntelApi {
    @GET("v1/threat-intel")
    suspend fun threatIntel(
        @Header("X-API-Key") apiKey: String?
    ): ThreatIntelResponse
}

object ThreatIntelClient {
    fun create(): ThreatIntelApi? {
        if (!ThreatIntelConfig.ENABLED) return null
        val http = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .build()
        return Retrofit.Builder()
            .baseUrl(ThreatIntelConfig.BASE_URL)
            .client(http)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(ThreatIntelApi::class.java)
    }
}
