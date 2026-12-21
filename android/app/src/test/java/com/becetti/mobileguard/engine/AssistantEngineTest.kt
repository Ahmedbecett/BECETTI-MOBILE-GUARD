package com.becetti.mobileguard.engine

import com.becetti.mobileguard.core.engine.AssistantEngine
import com.becetti.mobileguard.core.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AssistantEngineTest {

    @Test
    fun `pasted BaridiMob scam is routed to message analysis with critical result`() {
        val answer = AssistantEngine.answer(
            "ALGERIE POSTE: Votre carte EDAHABIA sera bloquee. Confirmez votre code OTP ici : http://baridimob-verify.xyz/login"
        )
        assertEquals(AssistantEngine.Topic.MESSAGE_ANALYSIS, answer.topic)
        assertNotNull(answer.result)
        assertEquals(RiskLevel.CRITICAL, answer.result!!.level)
    }

    @Test
    fun `bare suspicious link is routed to URL analysis`() {
        val answer = AssistantEngine.answer("https://algeriepostee.dz/connexion")
        assertEquals(AssistantEngine.Topic.URL_ANALYSIS, answer.topic)
        assertTrue(answer.result!!.score >= RiskLevel.HIGH.minScore)
    }

    @Test
    fun `BaridiMob question is classified`() {
        val answer = AssistantEngine.answer("Comment savoir si un message BaridiMob est legitime ?")
        assertEquals(AssistantEngine.Topic.BANKING_BARIDIMOB, answer.topic)
    }

    @Test
    fun `Edahabia question in Arabic is classified`() {
        val answer = AssistantEngine.answer("كيف أحمي البطاقة الذهبية من الاحتيال؟")
        assertEquals(AssistantEngine.Topic.EDAHABIA_CARD, answer.topic)
    }

    @Test
    fun `OTP question is classified`() {
        val answer = AssistantEngine.answer("Is it safe to share an OTP code if someone says they are support?")
        assertEquals(AssistantEngine.Topic.OTP_AND_CODES, answer.topic)
    }

    @Test
    fun `greeting and unknown fall back gracefully`() {
        assertEquals(AssistantEngine.Topic.GREETING, AssistantEngine.answer("Salam").topic)
        assertEquals(AssistantEngine.Topic.DEFAULT_HELP, AssistantEngine.answer("xyz").topic)
    }
}
