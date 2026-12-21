package com.becetti.mobileguard.core.engine

import java.text.Normalizer

/**
 * Normalises Arabic / French / English / Algerian Darija (incl. Arabizi)
 * text so scam phrases match regardless of accents, hamza forms or
 * tatweel decoration.
 *
 * Deliberately conservative: it never invents meaning, it only folds
 * equivalent spellings of the same characters.
 */
object TextNormalizer {

    private val arabicDiacritics = Regex("[\\u064B-\\u065F\\u0670]")
    private val tatweel = Regex("\\u0640")
    private val latinAccents = Regex("\\p{Mn}+")
    private val whitespace = Regex("\\s+")

    fun normalize(input: String): String {
        var text = input.trim().lowercase()
        // Arabic letter folding: hamza/alef variants, teh marbuta, alef maqsura.
        text = text
            .replace('إ', 'ا').replace('أ', 'ا').replace('آ', 'ا').replace('ٱ', 'ا')
            .replace('ة', 'ه').replace('ى', 'ي').replace('ؤ', 'و').replace('ئ', 'ي')
        // آ (alef madda) can survive as composite after NFD; fold again below.
        text = arabicDiacritics.replace(text, "")
        text = tatweel.replace(text, "")
        // Strip Latin accents (é -> e ...) so "bloquée" matches "bloquee".
        text = Normalizer.normalize(text, Normalizer.Form.NFD)
        text = latinAccents.replace(text, "")
        text = text
            .replace('إ', 'ا').replace('أ', 'ا').replace('آ', 'ا')
            .replace('ة', 'ه').replace('ى', 'ي')
        return whitespace.replace(text, " ").trim()
    }

    /** True when [normalizedText] contains any of [phrases] (already normalized). */
    fun containsAny(normalizedText: String, phrases: Collection<String>): String? =
        phrases.firstOrNull { it.isNotEmpty() && normalizedText.contains(it) }

    /**
     * Levenshtein edit distance, used for typosquat detection
     * (e.g. "algeriepostee.dz" vs the official "algerieposte.dz").
     * Hostnames are short, so the simple O(n*m) DP is fine.
     */
    fun editDistance(a: String, b: String): Int {
        if (a == b) return 0
        if (a.isEmpty()) return b.length
        if (b.isEmpty()) return a.length
        var previous = IntArray(b.length + 1) { it }
        var current = IntArray(b.length + 1)
        for (i in 1..a.length) {
            current[0] = i
            for (j in 1..b.length) {
                val substitutionCost = if (a[i - 1] == b[j - 1]) 0 else 1
                current[j] = minOf(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + substitutionCost
                )
            }
            val tmp = previous; previous = current; current = tmp
        }
        return previous[b.length]
    }
}
