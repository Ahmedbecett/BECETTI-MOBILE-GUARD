package com.becetti.mobileguard.core.engine

import com.becetti.mobileguard.core.model.AnalysisResult

/**
 * AI Security Assistant brain (v1.0 shipped logic).
 *
 * Honest architecture: there is NO external LLM call in this build. The
 * assistant is a deterministic, on-device expert system that:
 *  1. routes pasted messages / links straight into the real detection
 *     engines ([SmsFraudEngine] / [UrlAnalyzer]) and returns their evidence,
 *  2. classifies security questions by topic (BaridiMob, Edahabia, OTP,
 *     overlay attacks, root, permissions, scanning, privacy) and returns a
 *     structured topic the UI localises (Arabic/French/English).
 *
 * A cloud NLP model can be added later behind the same interface; it must
 * complement these verified rules, never replace them (product spec).
 */
object AssistantEngine {

    enum class Topic {
        GREETING,
        BANKING_BARIDIMOB,
        EDAHABIA_CARD,
        OTP_AND_CODES,
        OVERLAY_ATTACK,
        ROOT_AND_DEVICE_TRUST,
        PERMISSIONS,
        SCANNING,
        PRIVACY,
        MESSAGE_ANALYSIS,
        URL_ANALYSIS,
        DEFAULT_HELP
    }

    data class Answer(
        val topic: Topic,
        /** Non-null when the input was analysed as a message or a URL. */
        val result: AnalysisResult? = null,
        val detectedUrl: String? = null
    )

    fun answer(rawText: String): Answer {
        val text = TextNormalizer.normalize(rawText)
        if (text.isBlank()) return Answer(Topic.DEFAULT_HELP)

        val urls = UrlAnalyzer.extractUrls(rawText)
        val messageResult = SmsFraudEngine.analyze(rawText)

        // 0) A bare link (the whole input is one URL) -> URL analysis.
        val trimmed = rawText.trim()
        if (urls.size == 1 && trimmed.length <= urls.first().length + 2) {
            val urlResult = UrlAnalyzer.analyze(urls.first())
            return Answer(Topic.URL_ANALYSIS, urlResult, urls.first())
        }

        // 1) Anything that looks like a real suspicious message or carries a
        //    link goes through the actual fraud engines first.
        val looksLikeMessage = messageResult.score >= 20 || text.length > 60
        if (urls.isNotEmpty() && !looksLikeMessage) {
            val urlResult = UrlAnalyzer.analyze(urls.first())
            return Answer(Topic.URL_ANALYSIS, urlResult, urls.first())
        }
        if (looksLikeMessage && (urls.isNotEmpty() || messageResult.score >= 20)) {
            return Answer(Topic.MESSAGE_ANALYSIS, messageResult, urls.firstOrNull())
        }

        // 2) Short security questions -> topic classification.
        val topic = classify(text)
        return Answer(topic)
    }

    private fun classify(normalized: String): Topic {
        fun has(vararg phrases: String) = phrases.any { normalized.contains(it) }

        // Banking brands first: their scams are the #1 local threat.
        if (has("baridimob", "baridiweb", "بريدي موب", "algerie poste", "algerieposte", "ccp")) {
            return Topic.BANKING_BARIDIMOB
        }
        if (has("edahabia", "e-dahabia", "الذهبيه", "golden card", "carte doree", "بطاقه ذهبيه")) {
            return Topic.EDAHABIA_CARD
        }
        if (has("otp", "رمز التحقق", "كود التفعيل", "verification code", "code de verification", "pin", "الرمز السري", "cvv")) {
            return Topic.OTP_AND_CODES
        }
        if (has("overlay", "superposition", "حقن", "يرسم فوق", "فوق التطبيق", "flottante", "hijack", "اختطاف")) {
            return Topic.OVERLAY_ATTACK
        }
        if (has("root", "روت", "su ", "test-keys", "مخترق جهازي", "device compromised", "pirate")) {
            return Topic.ROOT_AND_DEVICE_TRUST
        }
        if (has("permission", "صلاحي", "اذونات", "autorisation", "accessibility", "امكانيه الوصول")) {
            return Topic.PERMISSIONS
        }
        if (has("privacy", "خصوصي", "confidential", "vie privee", "بياناتي", "my data")) {
            return Topic.PRIVACY
        }
        if (has("scan", "فحص", "scanner", "analyser", "analyse", "check", "فحص الهاتف", "quick scan")) {
            return Topic.SCANNING
        }
        if (has("salam", "hello", "bonjour", "salut", "مرحبا", "سلام", "hi")) {
            return Topic.GREETING
        }
        return Topic.DEFAULT_HELP
    }
}
