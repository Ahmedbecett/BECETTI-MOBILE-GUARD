package com.becetti.mobileguard.engine

import com.becetti.mobileguard.core.engine.DnsCodec
import com.becetti.mobileguard.core.engine.FirewallRules
import com.becetti.mobileguard.core.engine.IntegrityChecker
import com.becetti.mobileguard.core.engine.LinkGuardExtractor
import com.becetti.mobileguard.core.engine.NetworkInspector
import com.becetti.mobileguard.core.engine.PacketParser
import com.becetti.mobileguard.core.engine.RemoteAccessDetector
import com.becetti.mobileguard.core.engine.UrlAnalyzer
import com.becetti.mobileguard.core.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

/**
 * Unit tests for the v1.0-expansion engines: packet codec, DNS codec,
 * firewall rules, network inspector and the Link Guard extractor.
 * All pure JVM - no Android runtime involved.
 */
class NewEnginesTest {

    private val clientIp: InetAddress = InetAddress.getByName("10.0.0.2")
    private val serverIp: InetAddress = InetAddress.getByName("93.184.216.34")

    // ------------------------------------------------------------------
    // PacketParser
    // ------------------------------------------------------------------

    @Test
    fun `ipv4 TCP packet round-trips through builder and parser`() {
        val payload = "GET / HTTP/1.0\r\n\r\n".toByteArray()
        val segment = PacketParser.buildTcpSegment(
            source = clientIp,
            destination = serverIp,
            sourcePort = 51123,
            destinationPort = 80,
            sequence = 1000,
            acknowledgment = 5000,
            flags = PacketParser.FLAG_PSH or PacketParser.FLAG_ACK,
            payload = payload
        )
        val packet = PacketParser.buildIpv4(clientIp, serverIp, PacketParser.IPPROTO_TCP, segment, 7)

        // IP header checksum must validate (recompute over itself == 0).
        assertEquals(0, PacketParser.internetChecksum(packet, 0, 20))

        val ip = PacketParser.parseIp(packet)!!
        assertEquals(4, ip.version)
        assertEquals(clientIp, ip.source)
        assertEquals(serverIp, ip.destination)
        assertEquals(PacketParser.IPPROTO_TCP, ip.protocol)

        val tcp = PacketParser.parseTcp(packet, ip)!!
        assertEquals(51123, tcp.sourcePort)
        assertEquals(80, tcp.destinationPort)
        assertEquals(1000L, tcp.sequence)
        assertEquals(5000L, tcp.acknowledgment)
        assertTrue(tcp.hasPsh && tcp.hasAck)
        assertEquals(payload.size, tcp.payloadLength)
        assertEquals(
            "GET / HTTP/1.0\r\n\r\n",
            String(packet, tcp.payloadOffset, tcp.payloadLength, Charsets.US_ASCII)
        )

        // TCP checksum (with pseudo-header) must validate to zero too.
        val segLen = ip.totalLength - ip.headerLength
        val pseudoSum = PacketParser.internetChecksum(
            pseudoHeader(clientIp, serverIp, PacketParser.IPPROTO_TCP, segLen) +
                packet.copyOfRange(ip.payloadOffset, ip.payloadOffset + segLen)
        )
        assertEquals(0, pseudoSum)
    }

    @Test
    fun `ipv6 UDP packet round-trips and checksum validates`() {
        val src6 = InetAddress.getByName("fd00::2")
        val dst6 = InetAddress.getByName("2606:2800:220:1:248:1893:25c8:1946")
        val datagram = PacketParser.buildUdpDatagram(
            src6, dst6, 53, 53111, byteArrayOf(1, 2, 3, 4, 5)
        )
        val packet = PacketParser.buildIpv6(src6, dst6, PacketParser.IPPROTO_UDP, datagram)

        val ip = PacketParser.parseIp(packet)!!
        assertEquals(6, ip.version)
        assertEquals(PacketParser.IPPROTO_UDP, ip.protocol)

        val udp = PacketParser.parseUdp(packet, ip)!!
        assertEquals(53, udp.sourcePort)
        assertEquals(53111, udp.destinationPort)
        assertEquals(5, udp.payloadLength)

        val segLen = 8 + 5
        val pseudo = pseudoHeaderV6(src6, dst6, PacketParser.IPPROTO_UDP, segLen)
        assertEquals(
            0,
            PacketParser.internetChecksum(
                pseudo + packet.copyOfRange(ip.payloadOffset, ip.payloadOffset + segLen)
            )
        )
    }

    @Test
    fun `malformed packets are rejected by the parser`() {
        assertEquals(null, PacketParser.parseIp(byteArrayOf(0x45, 0x00)))
        assertEquals(null, PacketParser.parseIp(ByteArray(60))) // version 0
        val truncated = PacketParser.buildIpv4(
            clientIp, serverIp, PacketParser.IPPROTO_TCP, ByteArray(20), 1
        ).copyOf(25)
        assertEquals(null, PacketParser.parseIp(truncated))
    }

    @Test
    fun `recomputed TCP checksum validates after port rewrite`() {
        val segment = PacketParser.buildTcpSegment(
            clientIp, serverIp, 40000, 443, 42, 84,
            PacketParser.FLAG_ACK, byteArrayOf(9, 9, 9)
        )
        val packet = PacketParser.buildIpv4(clientIp, serverIp, PacketParser.IPPROTO_TCP, segment, 3)
        val ip = PacketParser.parseIp(packet)!!
        val tcp = PacketParser.parseTcp(packet, ip)!!
        // Simulate the classic port-rewrite: change dest port, zero + recompute.
        PacketParser.putU16(packet, ip.payloadOffset + 2, 4444)
        PacketParser.recomputeTcpChecksum(packet, ip)
        val segLen = ip.payloadLength
        assertEquals(
            0,
            PacketParser.internetChecksum(
                pseudoHeader(clientIp, serverIp, PacketParser.IPPROTO_TCP, segLen) +
                    packet.copyOfRange(ip.payloadOffset, ip.payloadOffset + segLen)
            )
        )
    }

    // ------------------------------------------------------------------
    // DnsCodec
    // ------------------------------------------------------------------

    private fun dnsQuery(name: String, qtype: Int = 1, id: Int = 0x1234): ByteArray {
        val out = ArrayList<Byte>()
        fun b(v: Int) { out += v.toByte() }
        b(id shr 8); b(id)
        b(0x01); b(0x00)          // flags: RD
        b(0); b(1)                // qdcount
        b(0); b(0); b(0); b(0); b(0); b(0)
        for (label in name.split(".")) {
            b(label.length)
            for (c in label) b(c.code)
        }
        b(0)
        b(qtype shr 8); b(qtype)
        b(0); b(1) // QCLASS = IN
        return out.toByteArray()
    }

    @Test
    fun `DNS question parses with lowercase name and type`() {
        val query = dnsQuery("WWW.Evil-Example.COM", qtype = 28)
        assertTrue(DnsCodec.isStandardQuery(query))
        val q = DnsCodec.parseQuestion(query)!!
        assertEquals("www.evil-example.com", q.name)
        assertEquals(28, q.type)
    }

    @Test
    fun `NXDOMAIN response has QR set, rcode 3 and zero counts`() {
        val query = dnsQuery("phish-becetti.xyz")
        val response = DnsCodec.buildNxDomainResponse(query)!!
        assertFalse(DnsCodec.isStandardQuery(response))
        val flags = PacketParser.u16(response, 2)
        assertTrue(flags and 0x8000 != 0)          // QR
        assertEquals(3, flags and 0x000F)          // rcode NXDOMAIN
        assertEquals(1, PacketParser.u16(response, 4)) // qdcount preserved
        assertEquals(0, PacketParser.u16(response, 6)) // ancount
        assertEquals(0, PacketParser.u16(response, 8)) // nscount
        assertEquals(0, PacketParser.u16(response, 10)) // arcount
        val q = DnsCodec.parseQuestion(response)!!
        assertEquals("phish-becetti.xyz", q.name)
    }

    @Test
    fun `DNS responses are not mistaken for queries`() {
        val response = DnsCodec.buildNxDomainResponse(dnsQuery("ads.example.com"))!!
        assertEquals(null, DnsCodec.buildNxDomainResponse(response))
    }

    // ------------------------------------------------------------------
    // FirewallRules
    // ------------------------------------------------------------------

    @Test
    fun `firewall blocks listed domains and their subdomains`() {
        val rules = FirewallRules(domains = setOf("evil.com", "*.bad.net", "Ads.Example.DZ."))
        assertTrue(rules.isDomainBlocked("evil.com"))
        assertTrue(rules.isDomainBlocked("sub.evil.com"))
        assertTrue(rules.isDomainBlocked("deep.sub.bad.net"))
        assertTrue(rules.isDomainBlocked("ADS.EXAMPLE.DZ"))
        assertFalse(rules.isDomainBlocked("notevil.com"))
        assertFalse(rules.isDomainBlocked("evil.com.attacker.org"))
        assertFalse(rules.isDomainBlocked(""))
    }

    @Test
    fun `official banking domains can never be blocked by feed data`() {
        // Even a poisoned feed containing the official domain must not
        // take BaridiMob connectivity down.
        val rules = FirewallRules(
            domains = setOf("algerieposte.dz", "poste.dz", "baridiweb.poste.dz")
        )
        assertFalse(rules.isDomainBlocked("algerieposte.dz"))
        assertFalse(rules.isDomainBlocked("www.algerieposte.dz"))
        assertFalse(rules.isDomainBlocked("baridiweb.poste.dz"))
    }

    @Test
    fun `firewall updates replace the domain set`() {
        val rules = FirewallRules(domains = setOf("old.example.com"))
        assertTrue(rules.isDomainBlocked("old.example.com"))
        rules.updateDomains(setOf("new.example.com"))
        assertFalse(rules.isDomainBlocked("old.example.com"))
        assertTrue(rules.isDomainBlocked("new.example.com"))
    }

    @Test
    fun `blocked IP matching is exact and normalised`() {
        val rules = FirewallRules(ips = setOf("203.0.113.66"))
        assertTrue(rules.isIpBlocked(InetAddress.getByName("203.0.113.66")))
        assertFalse(rules.isIpBlocked(InetAddress.getByName("203.0.113.67")))
    }

    // ------------------------------------------------------------------
    // NetworkInspector
    // ------------------------------------------------------------------

    private val arpText = """
        IP address     HW type     Flags       HW address            Mask     Device
        192.168.1.1    0x1         0x2         aa:bb:cc:dd:ee:01     *        wlan0
        192.168.1.42   0x1         0x2         00:11:22:33:44:55     *        wlan0
        192.168.1.99   0x1         0x0         00:00:00:00:00:00     *        wlan0
    """.trimIndent()

    @Test
    fun `ARP table parser skips header and incomplete entries`() {
        val entries = NetworkInspector.parseArpTable(arpText)
        assertEquals(2, entries.size)
        assertEquals("192.168.1.1", entries[0].ip)
        assertEquals("aa:bb:cc:dd:ee:01", entries[0].mac)
        assertEquals("wlan0", entries[0].iface)
    }

    @Test
    fun `gateway bound to two MACs is flagged as ARP spoofing`() {
        val conflicted = arpText + "\n192.168.1.1    0x1         0x2         aa:bb:cc:dd:ee:02     *        wlan0"
        val report = NetworkInspector.assess(
            NetworkInspector.NetworkSnapshot(
                gatewayIp = "192.168.1.1",
                arpEntries = NetworkInspector.parseArpTable(conflicted),
                dnsServers = listOf("192.168.1.1"),
                ssid = "HomeWiFi",
                capturedAtMillis = 123L
            )
        )
        assertTrue(report.arpSuspect)
        assertEquals(2, report.gatewayMacs.size)
        assertTrue(report.score >= 65)
        assertEquals(RiskLevel.HIGH, report.level)
    }

    @Test
    fun `single gateway MAC with DNS is clean`() {
        val report = NetworkInspector.assess(
            NetworkInspector.NetworkSnapshot(
                gatewayIp = "192.168.1.1",
                arpEntries = NetworkInspector.parseArpTable(arpText),
                dnsServers = listOf("1.1.1.1"),
                ssid = "HomeWiFi",
                capturedAtMillis = 456L
            )
        )
        assertFalse(report.arpSuspect)
        assertEquals(listOf("aa:bb:cc:dd:ee:01"), report.gatewayMacs)
        assertEquals(0, report.score)
        assertEquals(RiskLevel.SAFE, report.level)
    }

    // ------------------------------------------------------------------
    // LinkGuardExtractor
    // ------------------------------------------------------------------

    @Test
    fun `extractor finds https www and bare-domain links amid chat text`() {
        val text = "Salam, check this https://baridimob-secure.xyz/login/via?x=1 " +
            "and www.algerieposte.dz or visit poste.dz."
        val urls = LinkGuardExtractor.extractUrls(text)
        assertTrue(urls.any { it.contains("baridimob-secure.xyz") })
        assertTrue(urls.any { it.contains("www.algerieposte.dz") })
        assertTrue(urls.any { it == "poste.dz" })
    }

    @Test
    fun `extractor trims trailing sentence punctuation`() {
        val urls = LinkGuardExtractor.extractUrls("See https://example.com/path.")
        assertEquals(listOf("https://example.com/path"), urls)
    }

    @Test
    fun `extractor ignores plain words and phone numbers`() {
        val urls = LinkGuardExtractor.extractUrls(
            "My number is 0550123456 and code is 123456, no links here"
        )
        assertTrue(urls.isEmpty())
    }

    @Test
    fun `extractor deduplicates across multiple texts`() {
        val urls = LinkGuardExtractor.extractFromTexts(
            listOf("a https://x.example.com/1", "b https://x.example.com/1 again")
        )
        assertEquals(1, urls.size)
    }

    // ------------------------------------------------------------------
    // RemoteAccessDetector
    // ------------------------------------------------------------------

    @Test
    fun `no remote access tools is clean`() {
        val report = RemoteAccessDetector.assess(
            installedPackages = setOf("com.example.chat"),
            runningPackages = setOf("com.example.chat")
        )
        assertFalse(report.hasAny)
        assertEquals(0, report.score)
        assertEquals(RiskLevel.SAFE, report.level)
    }

    @Test
    fun `installed AnyDesk is flagged, running scores higher`() {
        val installedOnly = RemoteAccessDetector.assess(
            installedPackages = setOf("com.anydesk.anydeskandroid"),
            runningPackages = emptySet()
        )
        assertTrue(installedOnly.hasAny)
        assertFalse(installedOnly.hasRunning)
        assertEquals(40, installedOnly.score)

        val running = RemoteAccessDetector.assess(
            installedPackages = setOf("com.anydesk.anydeskandroid"),
            runningPackages = setOf("com.anydesk.anydeskandroid")
        )
        assertTrue(running.hasRunning)
        assertEquals(70, running.score)
        assertEquals(RiskLevel.HIGH, running.level)
        assertEquals("AnyDesk", running.findings.single().displayName)
    }

    // ------------------------------------------------------------------
    // IntegrityChecker
    // ------------------------------------------------------------------

    private fun facts(
        installed: Boolean,
        cert: String? = null,
        installer: String? = "com.android.vending"
    ) = IntegrityChecker.AppFacts(
        packageName = "ru.bpc.mobilebank.bpc",
        serviceName = "BaridiMob",
        installed = installed,
        certSha256 = cert,
        installerPackage = installer
    )

    @Test
    fun `not installed official app verdict`() {
        val report = IntegrityChecker.assess(facts(installed = false, installer = null))
        assertEquals(IntegrityChecker.Verdict.NOT_INSTALLED, report.verdict)
        assertFalse(report.suspiciousInstaller)
    }

    @Test
    fun `installed official app without recorded fingerprint is unverified, not accused`() {
        // OFFICIAL_CERT_SHA256 is intentionally empty until recorded on a
        // real device: the engine must not claim forgery from thin air.
        val report = IntegrityChecker.assess(facts(installed = true, cert = "AB12"))
        assertEquals(
            IntegrityChecker.Verdict.OFFICIAL_UNVERIFIED_FINGERPRINT,
            report.verdict
        )
        assertFalse(report.suspiciousInstaller)
    }

    @Test
    fun `sideloaded official package id is a tampering signal`() {
        val report = IntegrityChecker.assess(
            facts(installed = true, cert = "AB12", installer = "org.telegram.messenger")
        )
        assertTrue(report.suspiciousInstaller)
    }

    // ------------------------------------------------------------------
    // Wi-Fi encryption classification + scoring
    // ------------------------------------------------------------------

    @Test
    fun `encryption classification from scan capabilities`() {
        assertEquals("OPEN", NetworkInspector.classifyEncryption("[ESS]"))
        assertEquals("WEP", NetworkInspector.classifyEncryption("[WEP][ESS]"))
        assertEquals("WPA", NetworkInspector.classifyEncryption("[WPA-PSK-TKIP][ESS]"))
        assertEquals(
            "WPA2",
            NetworkInspector.classifyEncryption("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]")
        )
        assertEquals("WPA3", NetworkInspector.classifyEncryption("[SAE-CCMP][RSN-PSK-CCMP]"))
    }

    @Test
    fun `open Wi-Fi raises the network score`() {
        val report = NetworkInspector.assess(
            NetworkInspector.NetworkSnapshot(
                gatewayIp = "192.168.1.1",
                arpEntries = NetworkInspector.parseArpTable(arpText),
                dnsServers = listOf("192.168.1.1"),
                ssid = "CafeWiFi",
                capturedAtMillis = 1L,
                wifiEncryption = "OPEN"
            )
        )
        assertEquals("OPEN", report.wifiEncryption)
        assertEquals(35, report.score)
        assertEquals(RiskLevel.LOW, report.level)
    }

    // ------------------------------------------------------------------
    // Notification Guard pipeline (extractor + analyser, host-only logic)
    // ------------------------------------------------------------------

    @Test
    fun `notification text with fake banking link analyses HIGH`() {
        val notificationText =
            "Algérie Poste: votre carte Edahabia est bloquée. Vérifiez ici: https://baridimob-activation.xyz/connexion"
        val urls = LinkGuardExtractor.extractUrls(notificationText)
        assertEquals(1, urls.size)
        val result = UrlAnalyzer.analyze(urls.single(), emptySet())
        assertTrue(
            "expected HIGH+ but was ${result.level} (${result.score})",
            result.level >= RiskLevel.HIGH
        )
    }

    @Test
    fun `notification with official link stays SAFE`() {
        val urls = LinkGuardExtractor.extractUrls(
            "Votre relevé est disponible sur https://baridiweb.poste.dz"
        )
        assertEquals(1, urls.size)
        val result = UrlAnalyzer.analyze(urls.single(), emptySet())
        assertEquals(RiskLevel.SAFE, result.level)
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /** IPv4 pseudo-header exactly as PacketParser builds it internally. */
    private fun pseudoHeader(src: InetAddress, dst: InetAddress, proto: Int, len: Int): ByteArray {
        val out = ByteArray(12)
        System.arraycopy(src.address, 0, out, 0, 4)
        System.arraycopy(dst.address, 0, out, 4, 4)
        PacketParser.putU16(out, 10, len)
        out[9] = proto.toByte()
        return out
    }

    /** IPv6 pseudo-header (40 bytes) exactly as PacketParser builds it. */
    private fun pseudoHeaderV6(src: InetAddress, dst: InetAddress, proto: Int, len: Int): ByteArray {
        val out = ByteArray(40)
        System.arraycopy(src.address, 0, out, 0, 16)
        System.arraycopy(dst.address, 0, out, 16, 16)
        PacketParser.putU16(out, 34, len)
        out[39] = proto.toByte()
        return out
    }

    @Test
    fun `sanity - parser rejects empty binaries without crashing`() {
        assertEquals(null, PacketParser.parseIp(ByteArray(0)))
    }
}
