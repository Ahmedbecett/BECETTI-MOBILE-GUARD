package com.becetti.mobileguard.engine

import com.becetti.mobileguard.core.engine.UrlAnalyzer
import com.becetti.mobileguard.core.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlAnalyzerTest {

    @Test
    fun `official Algérie Poste domain is safe`() {
        val result = UrlAnalyzer.analyze("https://www.algerieposte.dz/services")
        assertEquals(RiskLevel.SAFE, result.level)
        assertTrue(result.signals.any { it.key == "url_official_domain" })
    }

    @Test
    fun `official BaridiWeb subdomain is safe`() {
        val result = UrlAnalyzer.analyze("https://baridiweb.poste.dz/")
        assertEquals(RiskLevel.SAFE, result.level)
    }

    @Test
    fun `fake BaridiMob domain over http with abused TLD is high`() {
        val result = UrlAnalyzer.analyze("http://baridimob-verify.xyz/login")
        assertTrue(result.level >= RiskLevel.HIGH)
        assertTrue(result.signals.any { it.key == "url_brand_impersonation" })
    }

    @Test
    fun `typosquat of official domain is high`() {
        val result = UrlAnalyzer.analyze("https://algeriepostee.dz/connexion")
        assertTrue(result.level >= RiskLevel.HIGH)
        assertTrue(result.signals.any { it.key == "url_typosquat" })
    }

    @Test
    fun `verified blocklisted domain is critical even if it looks clean`() {
        val result = UrlAnalyzer.analyze(
            "https://totally-innocent-looking.com/x",
            knownMaliciousHosts = setOf("totally-innocent-looking.com")
        )
        assertEquals(RiskLevel.CRITICAL, result.level)
    }

    @Test
    fun `shortened http link is flagged but not critical alone`() {
        val result = UrlAnalyzer.analyze("http://bit.ly/3AbCdEf")
        assertTrue(result.signals.any { it.key == "url_shortener" })
        assertTrue(result.level < RiskLevel.CRITICAL)
    }

    @Test
    fun `urls are extracted from free text`() {
        val urls = UrlAnalyzer.extractUrls("Salam, click http://evil.example.com/x?id=1 merci www.poste.dz")
        assertEquals(2, urls.size)
    }

    @Test
    fun `bare shortened domain with path is extracted`() {
        val urls = UrlAnalyzer.extractUrls("دخل هنا: bit.ly/abc123")
        assertEquals(listOf("bit.ly/abc123"), urls)
    }
}
