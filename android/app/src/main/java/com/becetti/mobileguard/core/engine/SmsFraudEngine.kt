package com.becetti.mobileguard.core.engine

import com.becetti.mobileguard.core.model.AnalysisResult
import com.becetti.mobileguard.core.model.RiskLevel
import com.becetti.mobileguard.core.model.Signal
import com.becetti.mobileguard.core.model.ThreatCategory

/**
 * On-device SMS / message fraud analysis for Arabic, Algerian Darija
 * (Arabic script + Arabizi), French and English.
 *
 * Design rules enforced here:
 *  - Manual input only in v1.0: the user pastes/shares a message. The app
 *    never reads the SMS inbox secretly (which Play policy also forbids
 *    without a restricted-permission review).
 *  - Deterministic rules first. This engine produces *evidence*, and the
 *    UI must present it as such - a high score means "matches known fraud
 *    patterns", not "proven scam".
 *  - Legitimate security warnings ("never share your code") actively
 *    *reduce* the score, which cuts the most common false positive:
 *    genuine bank messages that warn the user.
 *  - No message content ever leaves the device from this engine.
 */
object SmsFraudEngine {

    // All phrases are stored in TextNormalizer-normalized form
    // (lowercase, no accents, ة -> ه, hamza folded).
    private val CREDENTIAL_REQUESTS = listOf(
        // French
        "code de verification", "code otp", "votre code", "le code recu",
        "donnez le code", "envoyez le code", "confirmez le code",
        "mot de passe", "votre pin", "code pin",
        // English
        "verification code", "confirm your code", "send us the code",
        "share the code", "your otp", "enter the code", "give me the code",
        "password", "your pin",
        // Arabic (normalized)
        "رمز التحقق", "كود التحقق", "كود التفعيل", "ادخل الكود",
        "ابعت الكود", "ابعتلي الكود", "ابعث الكود", "قولي الكود",
        "اعطيني الكود", "كلمه السر", "الرقم السري", "رقمك السري",
        "شارك الكود", "اكد الكود", "تاكيد الكود",
        // Algerian Darija (Arabizi)
        "ab3at l code", "ab3atli l code", "gouli l code", "a3tini l code",
        "code dyalek", "mot de passe dyalek"
    )

    private val CARD_SUSPENSION = listOf(
        "carte bloquee", "carte bloquee", "carte suspendue", "compte bloque",
        "will be blocked", "your card has been blocked", "card suspended",
        "بطاقتك محظوره", "البطاقه محظوره", "بطاقه موقوفه", "حسابك موقوف",
        "سيتم ايقاف", "تم ايقاف بطاقتك", "راهي تحبست", "تحبست",
        // Arabizi Darija
        "cartek t7abset", "cartek t7ebset", "t7absat lik", "tsaddet lik la carte"
    )

    private val URGENCY = listOf(
        "urgent", "immediatement", "dans les 24 heures", "within 24 hours",
        "act now", "expires immediately", "avant qu elle ne soit",
        "عاجل", "فورا", "باسرع وقت", "خلال 24 ساعه", "قبل 24 ساعه",
        "لا تتاخر", "الان والا"
    )

    private val MONEY_CLAIMS = listOf(
        "virement recu", "vous avez recu un virement", "virement effectue",
        "received a transfer", "you have received",
        "تم استلام مبلغ", "لقد استلمت تحويل", "وصلك تحويل",
        "وصلتك دراهم", "rab7et", "ربحت"
    )

    private val PRIZE_SCAMS = listOf(
        "vous avez gagne", "felicitations", "you won", "prize money",
        "loterie", "مبروك لقد ربحت", "ربحت جائزه", "ربحت مبلغ"
    )

    private val PAYMENT_REQUESTS = listOf(
        "payez maintenant", "envoyez de l argent", "transferez",
        "send money now", "pay immediately",
        "ادفع الان", "حول المبلغ", "ابعت الدراهم", "حول الدراهم"
    )

    private val FAKE_SUPPORT = listOf(
        "support technique", "service client officiel", "appelez immediatement le support",
        "فريق الدعم الفني", "اتصل بالدعم فورا"
    )

    /**
     * Legitimate banks warn users never to share codes. Presence of such a
     * warning is exculpatory evidence and lowers the credential signal.
     */
    private val LEGITIMATE_WARNINGS = listOf(
        "ne partagez jamais", "ne communiquez jamais", "do not share",
        "never share your code", "لا تشارك", "لا تعطي الكود لاي احد",
        "لا ترسل الكود لاي شخص", "mat3tich l code",
        "we will never ask", "لن نطلب منك ابدا"
    )

    private val PHONE_LIKE = Regex("""(\+?\d[\d\s.-]{7,}\d)""")

    fun analyze(
        rawText: String,
        senderHint: String? = null,
        knownMaliciousHosts: Set<String> = emptySet()
    ): AnalysisResult {
        val signals = mutableListOf<Signal>()
        val text = TextNormalizer.normalize(rawText)
        if (text.isBlank()) {
            return AnalysisResult(0, RiskLevel.SAFE, ThreatCategory.SMS_FRAUD, emptyList())
        }

        val urls = UrlAnalyzer.extractUrls(rawText)
        val urlReports = urls.map { UrlAnalyzer.analyze(it, knownMaliciousHosts) }
        val maxUrlScore = urlReports.maxOfOrNull { it.score } ?: 0

        val legitimateWarning = TextNormalizer.containsAny(text, LEGITIMATE_WARNINGS) != null

        // --- Credential / OTP theft attempt -------------------------------
        val credentialHit = TextNormalizer.containsAny(text, CREDENTIAL_REQUESTS)
        val credentialTheft = credentialHit != null
        if (credentialTheft) {
            signals += Signal(
                key = "sms_credential_request",
                weight = if (legitimateWarning) 8 else 30,
                evidence = credentialHit.orEmpty()
            )
        }
        if (legitimateWarning) {
            signals += Signal("sms_legitimate_warning", -18, "do-not-share wording")
        }

        // --- Banking brand impersonation -----------------------------------
        val brandHit = OfficialRegistry.BANKING_BRAND_TERMS.firstOrNull { text.contains(it) }
            ?: if (text.contains("ccp")) "ccp" else null
        val bankingBrand = brandHit != null
        if (bankingBrand) signals += Signal("sms_banking_brand", 15, brandHit.orEmpty())

        // --- Card / account suspension scare --------------------------------
        val suspensionHit = TextNormalizer.containsAny(text, CARD_SUSPENSION)
        val suspension = suspensionHit != null
        if (suspension) signals += Signal("sms_card_suspension", 25, suspensionHit.orEmpty())

        // --- Money / prize lure ---------------------------------------------
        if (TextNormalizer.containsAny(text, MONEY_CLAIMS) != null) {
            signals += Signal("sms_money_claim", 18)
        }
        if (TextNormalizer.containsAny(text, PRIZE_SCAMS) != null) {
            signals += Signal("sms_prize_lure", 18)
        }

        // --- Direct payment demand ------------------------------------------
        if (TextNormalizer.containsAny(text, PAYMENT_REQUESTS) != null) {
            signals += Signal("sms_payment_request", 20)
        }

        // --- Manufactured urgency --------------------------------------------
        if (TextNormalizer.containsAny(text, URGENCY) != null) {
            signals += Signal("sms_urgency", 12)
        }

        // --- Fake support impersonation ---------------------------------------
        if (TextNormalizer.containsAny(text, FAKE_SUPPORT) != null) {
            signals += Signal("sms_fake_support", 15)
        }
        if (PHONE_LIKE.containsMatchIn(text)) {
            signals += Signal("sms_phone_number", 5)
        }

        // --- Links --------------------------------------------------------------
        if (urls.isNotEmpty()) signals += Signal("sms_contains_link", 5, urls.first())
        urlReports.forEach { report ->
            // Include negative URL evidence too (e.g. official-domain link
            // lowers the score) - exculpatory evidence matters.
            report.signals.filter { it.key.startsWith("url_") && it.weight != 0 }
                .forEach { signals += it }
        }

        // --- Dangerous combinations (what real BaridiMob scams look like) ----
        if (bankingBrand && credentialTheft && !legitimateWarning) {
            signals += Signal("sms_banking_credential_combo", 25, "brand + credential request")
        }
        if (bankingBrand && suspension && urls.isNotEmpty()) {
            signals += Signal("sms_suspension_link_combo", 15, "brand + suspension + link")
        }
        if (credentialTheft && urls.isNotEmpty() && !legitimateWarning) {
            signals += Signal("sms_credential_link_combo", 15, "credential request + link")
        }

        if (!senderHint.isNullOrBlank() && credentialTheft) {
            val sender = TextNormalizer.normalize(senderHint)
            if (OfficialRegistry.BANKING_BRAND_TERMS.any { sender.contains(it.replace(" ", "")) }) {
                signals += Signal("sms_brand_sender_credential", 10, senderHint.take(30))
            }
        }

        // URL contribution: a verified/phishy link independently raises risk.
        val urlContribution = when {
            maxUrlScore >= 85 -> 30
            maxUrlScore >= 65 -> 22
            maxUrlScore >= 40 -> 12
            maxUrlScore >= 20 -> 5
            else -> 0
        }

        val patternScore = signals.sumOf { it.weight }
        val score = (patternScore + urlContribution).coerceIn(0, 100)
        val category = if (bankingBrand) ThreatCategory.BANKING_PHISHING else ThreatCategory.SMS_FRAUD

        return AnalysisResult(
            score = score,
            level = RiskLevel.forScore(score),
            category = category,
            signals = signals.sortedByDescending { it.weight },
            urls = urls
        )
    }
}
