package com.becetti.mobileguard.core.engine

import com.becetti.mobileguard.core.model.AnalysisResult
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.core.model.Signal
import com.becetti.mobileguard.core.model.ThreatCategory
import java.net.URI

/**
 * Deterministic URL phishing analyser (fully offline).
 *
 * Layers: official-domain verification, banking-brand impersonation,
 * typosquatting (edit distance), credential-in-URL abuse, IP-literal hosts,
 * URL shorteners, punycode, deep sub-domain chains, suspicious TLDs and a
 * locally-stored verified threat-intelligence blocklist.
 *
 * It never fetches the URL: a link checker that blindly opens scam links is
 * a liability, not a feature. Redirect/shortener expansion belongs to the
 * backend threat-intelligence service (opt-in).
 */
object UrlAnalyzer {

    private val URL_REGEX = Regex(
        // Scheme / www. links, plus bare domains *with a path* (bit.ly/abc123).
        // Requiring the path for bare domains avoids treating every
        // "word.word" in prose as a link.
        """(?i)\b((?:https?://|www\.)[^\s<>"']+|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}/[^\s<>"']+)"""
    )

    private val SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd",
        "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly", "s.id"
    )

    /** Cheap/free TLDs statistically over-represented in phishing kits. Low weight on purpose. */
    private val SUSPICIOUS_TLDS = setOf(
        "xyz", "top", "click", "live", "buzz", "info", "shop", "online", "site", "icu", "cfd"
    )

    private val IPV4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    /** Extract every URL-looking token from free text (SMS body, pasted message...). */
    fun extractUrls(text: String): List<String> =
        URL_REGEX.findAll(text).map { it.value.trimEnd('.', ',', ')', ']', '"', '\'') }
            .filter { it.length >= 4 }
            .distinct()
            .toList()

    data class ParsedUrl(
        val raw: String,
        val scheme: String,
        val host: String,
        val hasUserInfo: Boolean,
        val port: Int
    )

    fun parse(raw: String): ParsedUrl? {
        val candidate = when {
            raw.startsWith("http://", ignoreCase = true) -> raw
            raw.startsWith("https://", ignoreCase = true) -> raw
            raw.startsWith("www.", ignoreCase = true) -> "https://$raw"
            else -> "https://$raw"
        }
        val uri = try {
            URI(candidate)
        } catch (e: Exception) {
            null
        } ?: return null
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        return ParsedUrl(
            raw = raw,
            scheme = uri.scheme?.lowercase() ?: "https",
            host = host,
            hasUserInfo = !uri.userInfo.isNullOrBlank(),
            port = uri.port
        )
    }

    fun isShortener(host: String): Boolean = SHORTENERS.contains(host.lowercase())

    /**
     * @param knownMaliciousHosts verified threat-intel hosts (or suffixes)
     *        from the local database. Only *verified* entries may be passed
     *        here; unverified user reports must never raise scores.
     */
    fun analyze(rawUrl: String, knownMaliciousHosts: Set<String> = emptySet()): AnalysisResult {
        val signals = mutableListOf<Signal>()
        val parsed = parse(rawUrl.trim())

        if (parsed == null || parsed.host.isBlank()) {
            signals += Signal("url_unparseable", 40, rawUrl.take(80))
            return result(signals, ThreatCategory.URL_PHISHING, listOf(rawUrl))
        }

        val host = parsed.host
        val normalizedHost = TextNormalizer.normalize(host)
        val official = OfficialRegistry.isOfficialDomain(host)
        val brandInHost = OfficialRegistry.BANKING_BRAND_TERMS.any {
            normalizedHost.contains(it.replace(" ", "")) || normalizedHost.contains(it)
        }

        // Verified threat-intelligence hit dominates everything else.
        val intelHit = knownMaliciousHosts.any { bad ->
            val b = bad.lowercase().trim()
            host == b || host.endsWith(".$b")
        }
        if (intelHit) signals += Signal("url_known_malicious", 90, host)

        if (official) {
            signals += Signal("url_official_domain", -30, host)
            if (parsed.scheme == "http") signals += Signal("url_official_http", 10, host)
        } else {
            // Typosquat check FIRST: "algeriepostee.dz" contains the brand
            // text, but the precise diagnosis is the 1-edit lookalike.
            val lookalikes = listOf("algerieposte.dz", "poste.dz", "baridimob.dz", "baridiweb.dz")
            val bareHost = host.removePrefix("www.")
            val distance = lookalikes.minOf { TextNormalizer.editDistance(bareHost, it) }
            if (distance in 1..2) {
                signals += Signal("url_typosquat", 65, host)
            } else if (brandInHost) {
                signals += Signal("url_brand_impersonation", 55, host)
            }
        }

        if (IPV4.matches(host)) signals += Signal("url_ip_host", 25, host)
        if (host.contains("xn--")) signals += Signal("url_punycode", 20, host)
        if (parsed.hasUserInfo) signals += Signal("url_userinfo_abuse", 25, host)
        if (isShortener(host)) signals += Signal("url_shortener", 20, host)
        if (!official && parsed.scheme == "http") signals += Signal("url_http", 12, host)

        val labelCount = host.split('.').count { it.isNotBlank() }
        if (labelCount >= 5) signals += Signal("url_deep_subdomains", 10, host)

        val tld = host.substringAfterLast('.', "")
        if (tld in SUSPICIOUS_TLDS && !official) signals += Signal("url_suspicious_tld", 8, host)

        if (parsed.port != -1 && parsed.port != 80 && parsed.port != 443) {
            signals += Signal("url_unusual_port", 10, host)
        }

        // Brand name hidden in path/query while the host is unrelated:
        // classic "evil.com/baridimob-login" trick.
        if (!official && !brandInHost) {
            val pathAndQuery = rawUrl.lowercase().substringAfter(host, "")
            val normalizedPath = TextNormalizer.normalize(pathAndQuery)
            if (OfficialRegistry.BANKING_BRAND_TERMS.any { normalizedPath.contains(it.replace(" ", "")) }) {
                signals += Signal("url_brand_in_path", 30, host)
            }
        }

        return result(signals, ThreatCategory.URL_PHISHING, listOf(rawUrl))
    }

    private fun result(
        signals: List<Signal>,
        category: ThreatCategory,
        urls: List<String>
    ): AnalysisResult {
        val score = signals.sumOf { it.weight }.coerceIn(0, 100)
        return AnalysisResult(
            score = score,
            level = RiskLevel.forScore(score),
            category = category,
            signals = signals.sortedByDescending { it.weight },
            urls = urls
        )
    }
}
