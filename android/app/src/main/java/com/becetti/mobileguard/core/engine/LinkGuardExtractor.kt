package com.becetti.mobileguard.core.engine

/**
 * URL extraction for the opt-in Link Guard (messaging apps).
 *
 * Works purely on text already visible on screen in apps the user chose to
 * monitor. Extracted hosts are fed to the same offline [UrlAnalyzer] rules
 * as manual URL checks; nothing is transmitted anywhere.
 */
object LinkGuardExtractor {

    private val urlRegex = Regex(
        """(?i)(?:https?://|www\.)[^\s<>"'()\[\]{}]+""" +
            """|[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9][a-z0-9\-]*)*\.(?:com|net|org|dz|fr|info|xyz|top|click|live|online|site|shop|store|ru|cn|io|co|me|tv|bz|ws|cel|uno|club|life|fun|icu|monster|best|faith|review|trade|science|date|loan|men|party)(?:[/:?#][^\s<>"'()\[\]{}]*)?"""
    )

    private val trailingJunk = charArrayOf('.', ',', ';', ':', '!', '?', ')', ']', '}', '»', '"', '\'')

    fun extractUrls(text: String): List<String> {
        if (text.isBlank()) return emptyList()
        val found = LinkedHashSet<String>()
        for (match in urlRegex.findAll(text)) {
            val cleaned = match.value.trimEnd(*trailingJunk)
            if (cleaned.length >= 4 && cleaned.contains('.')) {
                found += cleaned
            }
        }
        return found.toList()
    }

    fun extractFromTexts(texts: List<String>): List<String> {
        val all = LinkedHashSet<String>()
        for (text in texts) all += extractUrls(text)
        return all.toList()
    }
}
