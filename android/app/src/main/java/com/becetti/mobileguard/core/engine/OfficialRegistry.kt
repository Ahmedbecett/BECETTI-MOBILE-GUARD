package com.becetti.mobileguard.core.engine

/**
 * Verified official identity registry for Algérie Poste banking services.
 *
 * Sources (checked 2026-12-21, see docs/ARCHITECTURE.md):
 *  - Google Play listing "BaridiMob" published by ALGERIE POSTE:
 *    package `ru.bpc.mobilebank.bpc`.
 *  - Algérie Poste current domains live under `poste.dz`
 *    (e.g. baridiweb.poste.dz, edcarte.poste.dz) and `algerieposte.dz`.
 *
 * IMPORTANT MAINTENANCE RULE: before any Play release, re-verify this list
 * from Algérie Poste's official site / Play Console, and fill in
 * [OFFICIAL_CERT_SHA256] with the SHA-256 of the official BaridiMob signing
 * certificate (read it from a device with the official app installed, via
 * `adb shell dumpsys package ru.bpc.mobilebank.bpc`). Until a fingerprint is
 * recorded here, certificate mismatch is reported as "unverified", never as
 * a hard verdict.
 */
object OfficialRegistry {

    /** Registrable domain suffixes operated by Algérie Poste. */
    val OFFICIAL_DOMAIN_SUFFIXES: Set<String> = setOf(
        "poste.dz",
        "algerieposte.dz"
    )

    /** Verified official Android package ids -> service name. */
    val OFFICIAL_PACKAGES: Map<String, String> = mapOf(
        "ru.bpc.mobilebank.bpc" to "BaridiMob"
    )

    /**
     * SHA-256 signing-certificate fingerprints (uppercase hex) per official
     * package. Intentionally empty until verified on a real device - the
     * engine must not claim impersonation from an unverified fingerprint.
     */
    val OFFICIAL_CERT_SHA256: Map<String, Set<String>> = emptyMap()

    /** Brand terms (normalized) that scammers abuse. */
    val BANKING_BRAND_TERMS: Set<String> = setOf(
        "baridimob", "baridiweb", "edahabia", "e-dahabia", "golden card",
        "algerie poste", "algerieposte", "بريدي موب", "الذهبيه", "بطاقه الذهبيه"
    )

    fun isOfficialDomain(host: String): Boolean {
        val h = host.trim().lowercase().trimEnd('.')
        return OFFICIAL_DOMAIN_SUFFIXES.any { suffix ->
            h == suffix || h.endsWith(".$suffix")
        }
    }

    fun isOfficialPackage(packageName: String): Boolean =
        OFFICIAL_PACKAGES.containsKey(packageName)

    /** True when normalized label/name uses a banking brand but is not official. */
    fun impersonatesBankingBrand(normalizedLabelOrPackage: String, packageName: String): Boolean {
        if (isOfficialPackage(packageName)) return false
        return BANKING_BRAND_TERMS.any { term ->
            // Package ids use dots/underscores instead of spaces.
            normalizedLabelOrPackage.contains(term) ||
                normalizedLabelOrPackage.contains(term.replace(" ", "")) ||
                normalizedLabelOrPackage.contains(term.replace(" ", "."))
        }
    }
}
