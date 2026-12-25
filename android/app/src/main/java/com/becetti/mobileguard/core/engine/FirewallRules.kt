package com.becetti.mobileguard.core.engine

import java.net.InetAddress

/**
 * Block decisions for the local VPN firewall.
 *
 * Sources (all on-device, user-controlled):
 *  - verified threat-intel domains (server feed, admin-verified only),
 *  - domains the user blocked locally from analysis results,
 *  - optionally, blocked IPs observed in analysis.
 *
 * Hard safety invariant: official Algérie Poste / BaridiMob domains can
 * NEVER be blocked by this ruleset, even if a poisoned feed contained them.
 * Fail-safe is "allow" for anything ambiguous — the firewall must never
 * silently break banking connectivity.
 */
class FirewallRules(
    domains: Set<String> = emptySet(),
    ips: Set<String> = emptySet()
) {
    @Volatile
    private var blockedDomains: Set<String> = normalizeDomains(domains)

    @Volatile
    private var blockedIps: Set<String> = normalizeIps(ips)

    fun updateDomains(domains: Set<String>) {
        blockedDomains = normalizeDomains(domains)
    }

    fun updateIps(ips: Set<String>) {
        blockedIps = normalizeIps(ips)
    }

    fun domainCount(): Int = blockedDomains.size

    fun isDomainBlocked(qnameRaw: String): Boolean {
        val qname = normalizeName(qnameRaw)
        if (qname.isEmpty()) return false
        if (OfficialRegistry.isOfficialDomain(qname)) return false
        var candidate: String? = qname
        while (candidate != null && candidate.isNotEmpty()) {
            if (candidate in blockedDomains) return true
            val dot = candidate.indexOf('.')
            candidate = if (dot >= 0) candidate.substring(dot + 1) else null
            if (candidate != null && !candidate.contains('.')) break
        }
        return false
    }

    fun isIpBlocked(address: InetAddress): Boolean {
        // NOTE: there is no official-IP registry (Algérie Poste IPs are not
        // stable/published), so IP blocking relies solely on the explicit
        // blocked-IP set — which only ever contains IPs from the verified
        // feed or the user's own confirmations. Domain blocking above is
        // where the hard official-domain exemption lives.
        return address.hostAddress?.lowercase() in blockedIps
    }

    companion object {
        fun normalizeName(raw: String): String =
            raw.trim().lowercase().trimEnd('.').removePrefix("*.").removePrefix(".")

        fun normalizeDomains(domains: Set<String>): Set<String> =
            domains.mapNotNull { d ->
                val n = normalizeName(d)
                n.takeIf { it.isNotEmpty() && it.contains('.') }
            }.toSet()

        fun normalizeIps(ips: Set<String>): Set<String> =
            ips.mapNotNull { raw ->
                runCatching { InetAddress.getByName(raw.trim()).hostAddress?.lowercase() }.getOrNull()
            }.toSet()
    }
}
