package com.becetti.mobileguard.engine

import com.becetti.mobileguard.core.engine.SmsFraudEngine
import com.becetti.mobileguard.core.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SmsFraudEngineTest {

    @Test
    fun `classic BaridiMob Edahabia OTP scam with phishing link is critical`() {
        val message =
            "ALGERIE POSTE: Votre carte EDAHABIA sera bloquee dans 24 heures. " +
                "Confirmez votre code OTP ici : http://baridimob-verify.xyz/login"
        val result = SmsFraudEngine.analyze(message)
        assertEquals(RiskLevel.CRITICAL, result.level)
        assertTrue(result.score >= 85)
        assertTrue(result.signals.any { it.key == "sms_banking_credential_combo" })
        assertTrue(result.signals.any { it.key == "url_brand_impersonation" })
    }

    @Test
    fun `Algerian Darija card-blocked credential scam is high or critical`() {
        val message =
            "سلام، البطاقة الذهبية تاعك راهي تحبست. ابعتلي الكود اللي وصلك في ميساج باش نصلحوهالك. " +
                "دخل هنا: bit.ly/abc123"
        val result = SmsFraudEngine.analyze(message)
        assertTrue("expected HIGH/CRITICAL but was ${result.level} (${result.score})",
            result.level >= RiskLevel.HIGH)
        assertTrue(result.signals.any { it.key == "sms_credential_request" })
    }

    @Test
    fun `Arabizi Darija OTP theft is detected`() {
        val message = "Salam, cartek t7abset, ab3atli l code li wslek bach n3awed neft7ha lik"
        val result = SmsFraudEngine.analyze(message)
        assertTrue(result.score >= RiskLevel.MEDIUM.minScore)
        assertTrue(result.signals.any { it.key == "sms_credential_request" })
    }

    @Test
    fun `legitimate bank message warning never to share the code stays low`() {
        val message =
            "BaridiMob: Votre code OTP est 123456. Ne partagez jamais votre code, " +
                "Algérie Poste ne vous le demandera jamais."
        val result = SmsFraudEngine.analyze(message)
        assertTrue("expected <= LOW but was ${result.level} (${result.score})",
            result.level <= RiskLevel.LOW)
        assertTrue(result.signals.any { it.key == "sms_legitimate_warning" })
    }

    @Test
    fun `plain account balance notification is safe`() {
        val message = "Votre solde CCP est de 12 500 DA. Merci de votre confiance."
        val result = SmsFraudEngine.analyze(message)
        assertTrue(result.level <= RiskLevel.LOW)
    }

    @Test
    fun `official domain link does not raise score to dangerous`() {
        val message = "Retrouvez vos services sur https://www.algerieposte.dz"
        val result = SmsFraudEngine.analyze(message)
        assertTrue(result.level <= RiskLevel.LOW)
        assertTrue(result.signals.any { it.key == "url_official_domain" })
    }

    @Test
    fun `empty message is safe`() {
        assertEquals(RiskLevel.SAFE, SmsFraudEngine.analyze("   ").level)
    }
}
