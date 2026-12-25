package com.becetti.mobileguard.core.engine

import java.net.InetAddress

/**
 * Minimal, allocation-light IPv4/IPv6 + TCP/UDP packet codec for the local
 * VPN firewall. Pure Kotlin/JVM (no Android APIs) so every behaviour here is
 * unit-testable: header parsing, header building and the Internet checksum
 * (RFC 1071) used by IP/TCP/UDP.
 *
 * Scope honesty: fragmentation is not reassembled (a VPN TUN with MTU 1500
 * rarely sees fragments from apps; fragments are dropped by the caller),
 * and IPv6 extension headers are reported as unsupported.
 */
object PacketParser {

    const val IPPROTO_ICMP = 1
    const val IPPROTO_TCP = 6
    const val IPPROTO_UDP = 17
    const val IPPROTO_ICMPV6 = 58

    // TCP flag bits (low 8 of the 9-bit flags field; NS is bit 8).
    const val FLAG_FIN = 0x01
    const val FLAG_SYN = 0x02
    const val FLAG_RST = 0x04
    const val FLAG_PSH = 0x08
    const val FLAG_ACK = 0x10

    data class ParsedIp(
        val version: Int,
        val headerLength: Int,
        val totalLength: Int,
        val protocol: Int,
        val identification: Int,
        val source: InetAddress,
        val destination: InetAddress,
        /** Absolute offset of the transport header inside the buffer. */
        val payloadOffset: Int,
        val payloadLength: Int
    )

    data class ParsedTcp(
        val sourcePort: Int,
        val destinationPort: Int,
        val sequence: Long,
        val acknowledgment: Long,
        val headerLength: Int,
        val flags: Int,
        /** Absolute offset of TCP payload inside the buffer. */
        val payloadOffset: Int,
        val payloadLength: Int
    ) {
        val hasSyn: Boolean get() = flags and FLAG_SYN != 0
        val hasAck: Boolean get() = flags and FLAG_ACK != 0
        val hasFin: Boolean get() = flags and FLAG_FIN != 0
        val hasRst: Boolean get() = flags and FLAG_RST != 0
        val hasPsh: Boolean get() = flags and FLAG_PSH != 0
    }

    data class ParsedUdp(
        val sourcePort: Int,
        val destinationPort: Int,
        val length: Int,
        val payloadOffset: Int,
        val payloadLength: Int
    )

    fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    fun u32(data: ByteArray, offset: Int): Long =
        ((data[offset].toLong() and 0xFF) shl 24) or
            ((data[offset + 1].toLong() and 0xFF) shl 16) or
            ((data[offset + 2].toLong() and 0xFF) shl 8) or
            (data[offset + 3].toLong() and 0xFF)

    fun putU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }

    fun putU32(data: ByteArray, offset: Int, value: Long) {
        data[offset] = (value ushr 24).toByte()
        data[offset + 1] = (value ushr 16).toByte()
        data[offset + 2] = (value ushr 8).toByte()
        data[offset + 3] = value.toByte()
    }

    /**
     * RFC 1071 ones-complement checksum over [length] bytes starting at
     * [offset]. Returns the 16-bit value to insert into a checksum field.
     * Odd trailing byte is padded with a zero low byte (per RFC).
     */
    fun internetChecksum(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += u16(data, i).toLong()
            i += 2
        }
        if (i < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8).toLong()
        }
        while (sum ushr 16 != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun parseIp(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): ParsedIp? {
        if (length < 20) return null
        val version = (data[offset].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4(data, offset, length)
            6 -> parseIpv6(data, offset, length)
            else -> null
        }
    }

    private fun parseIpv4(data: ByteArray, offset: Int, length: Int): ParsedIp? {
        val ihl = ((data[offset].toInt() and 0x0F) * 4)
        if (ihl < 20 || ihl > length) return null
        val totalLength = u16(data, offset + 2)
        if (totalLength < ihl || totalLength > length) return null
        val protocol = data[offset + 9].toInt() and 0xFF
        val src = InetAddress.getByAddress(data.copyOfRange(offset + 12, offset + 16))
        val dst = InetAddress.getByAddress(data.copyOfRange(offset + 16, offset + 20))
        return ParsedIp(
            version = 4,
            headerLength = ihl,
            totalLength = totalLength,
            protocol = protocol,
            identification = u16(data, offset + 4),
            source = src,
            destination = dst,
            payloadOffset = offset + ihl,
            payloadLength = totalLength - ihl
        )
    }

    private fun parseIpv6(data: ByteArray, offset: Int, length: Int): ParsedIp? {
        if (length < 40) return null
        val payloadLength = u16(data, offset + 4)
        val nextHeader = data[offset + 6].toInt() and 0xFF
        // Extension headers (0, 43, 44, 60) are not walked — caller drops.
        if (nextHeader == 0 || nextHeader == 43 || nextHeader == 44 || nextHeader == 60) return null
        val src = InetAddress.getByAddress(data.copyOfRange(offset + 8, offset + 24))
        val dst = InetAddress.getByAddress(data.copyOfRange(offset + 24, offset + 40))
        return ParsedIp(
            version = 6,
            headerLength = 40,
            totalLength = 40 + payloadLength,
            protocol = nextHeader,
            identification = 0,
            source = src,
            destination = dst,
            payloadOffset = offset + 40,
            payloadLength = payloadLength
        )
    }

    fun parseTcp(data: ByteArray, ip: ParsedIp): ParsedTcp? {
        val off = ip.payloadOffset
        if (ip.payloadLength < 20 || off + 20 > data.size) return null
        val headerLength = ((data[off + 12].toInt() ushr 4) and 0x0F) * 4
        if (headerLength < 20 || headerLength > ip.payloadLength) return null
        val flags = ((data[off + 12].toInt() and 0x01) shl 8) or (data[off + 13].toInt() and 0xFF)
        return ParsedTcp(
            sourcePort = u16(data, off),
            destinationPort = u16(data, off + 2),
            sequence = u32(data, off + 4),
            acknowledgment = u32(data, off + 8),
            headerLength = headerLength,
            flags = flags,
            payloadOffset = off + headerLength,
            payloadLength = ip.payloadLength - headerLength
        )
    }

    fun parseUdp(data: ByteArray, ip: ParsedIp): ParsedUdp? {
        val off = ip.payloadOffset
        if (ip.payloadLength < 8 || off + 8 > data.size) return null
        val len = u16(data, off + 4)
        if (len < 8 || len > ip.payloadLength) return null
        return ParsedUdp(
            sourcePort = u16(data, off),
            destinationPort = u16(data, off + 2),
            length = len,
            payloadOffset = off + 8,
            payloadLength = len - 8
        )
    }

    /** Builds a complete IPv4 packet (20-byte header + payload) with checksum. */
    fun buildIpv4(
        source: InetAddress,
        destination: InetAddress,
        protocol: Int,
        payload: ByteArray,
        identification: Int,
        ttl: Int = 64
    ): ByteArray {
        val packet = ByteArray(20 + payload.size)
        packet[0] = 0x45 // version 4, IHL 5
        packet[1] = 0
        putU16(packet, 2, packet.size)
        putU16(packet, 4, identification and 0xFFFF)
        putU16(packet, 6, 0x4000) // DF set, unfragmented
        packet[8] = ttl.toByte()
        packet[9] = protocol.toByte()
        System.arraycopy(source.address, 0, packet, 12, 4)
        System.arraycopy(destination.address, 0, packet, 16, 4)
        System.arraycopy(payload, 0, packet, 20, payload.size)
        putU16(packet, 10, internetChecksum(packet, 0, 20))
        return packet
    }

    /** Builds a complete IPv6 packet (40-byte header + payload). */
    fun buildIpv6(
        source: InetAddress,
        destination: InetAddress,
        nextHeader: Int,
        payload: ByteArray,
        hopLimit: Int = 64
    ): ByteArray {
        val packet = ByteArray(40 + payload.size)
        packet[0] = 0x60 // version 6, traffic class/flow label 0
        putU16(packet, 4, payload.size)
        packet[6] = nextHeader.toByte()
        packet[7] = hopLimit.toByte()
        System.arraycopy(source.address, 0, packet, 8, 16)
        System.arraycopy(destination.address, 0, packet, 24, 16)
        System.arraycopy(payload, 0, packet, 40, payload.size)
        return packet
    }

    private fun transportChecksum(
        source: InetAddress,
        destination: InetAddress,
        protocol: Int,
        segment: ByteArray,
        segmentOffset: Int,
        segmentLength: Int
    ): Int {
        val isV6 = source.address.size == 16
        // IPv4 pseudo-header: src+dst+0(8)+proto(8)+len(16) = 12 bytes.
        // IPv6 pseudo-header: src+dst+len(32)+0(24)+nextHeader(8) = 40 bytes.
        val pseudoHeaderLen = if (isV6) 40 else 12
        val pseudo = ByteArray(pseudoHeaderLen + segmentLength)
        System.arraycopy(source.address, 0, pseudo, 0, source.address.size)
        System.arraycopy(destination.address, 0, pseudo, source.address.size, destination.address.size)
        val lenPos = source.address.size * 2
        if (!isV6) {
            putU16(pseudo, lenPos + 2, segmentLength)
            pseudo[lenPos + 1] = protocol.toByte()
        } else {
            putU16(pseudo, lenPos + 2, segmentLength) // 32-bit length: 0,0,hi,lo
            pseudo[lenPos + 7] = protocol.toByte()
        }
        System.arraycopy(segment, segmentOffset, pseudo, pseudoHeaderLen, segmentLength)
        return internetChecksum(pseudo)
    }

    /** Builds a TCP segment (20-byte header, no options) with checksum. */
    fun buildTcpSegment(
        source: InetAddress,
        destination: InetAddress,
        sourcePort: Int,
        destinationPort: Int,
        sequence: Long,
        acknowledgment: Long,
        flags: Int,
        payload: ByteArray = ByteArray(0),
        window: Int = 65535
    ): ByteArray {
        val segment = ByteArray(20 + payload.size)
        putU16(segment, 0, sourcePort)
        putU16(segment, 2, destinationPort)
        putU32(segment, 4, sequence)
        putU32(segment, 8, acknowledgment)
        segment[12] = (((flags ushr 8) and 0x01) shl 4 or 0x50).toByte() // data offset 5 words
        segment[13] = (flags and 0xFF).toByte()
        putU16(segment, 14, window)
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, segment, 20, payload.size)
        val checksum = transportChecksum(source, destination, IPPROTO_TCP, segment, 0, segment.size)
        putU16(segment, 16, checksum)
        return segment
    }

    /** Builds a UDP datagram (header + payload) with checksum per RFC 768. */
    fun buildUdpDatagram(
        source: InetAddress,
        destination: InetAddress,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray
    ): ByteArray {
        val datagram = ByteArray(8 + payload.size)
        putU16(datagram, 0, sourcePort)
        putU16(datagram, 2, destinationPort)
        putU16(datagram, 4, datagram.size)
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, datagram, 8, payload.size)
        var checksum = transportChecksum(source, destination, IPPROTO_UDP, datagram, 0, datagram.size)
        if (checksum == 0) checksum = 0xFFFF // RFC 768: computed zero is sent as all-ones
        putU16(datagram, 6, checksum)
        return datagram
    }

    /** Zeroes and recomputes the IPv4 header checksum in place. */
    fun recomputeIpv4Checksum(data: ByteArray, offset: Int = 0) {
        data[offset + 10] = 0
        data[offset + 11] = 0
        val ihl = ((data[offset].toInt() and 0x0F) * 4)
        putU16(data, offset + 10, internetChecksum(data, offset, ihl))
    }

    /** Zeroes and recomputes the TCP checksum in place for the parsed segment. */
    fun recomputeTcpChecksum(data: ByteArray, ip: ParsedIp) {
        val off = ip.payloadOffset
        data[off + 16] = 0
        data[off + 17] = 0
        val checksum = transportChecksum(ip.source, ip.destination, IPPROTO_TCP, data, off, ip.payloadLength)
        putU16(data, off + 16, checksum)
    }

    /** Zeroes and recomputes the UDP checksum in place for the parsed datagram. */
    fun recomputeUdpChecksum(data: ByteArray, ip: ParsedIp, udp: ParsedUdp) {
        val off = ip.payloadOffset
        data[off + 6] = 0
        data[off + 7] = 0
        var checksum = transportChecksum(ip.source, ip.destination, IPPROTO_UDP, data, off, udp.length)
        if (checksum == 0) checksum = 0xFFFF
        putU16(data, off + 6, checksum)
    }

    fun wrapIp(source: InetAddress, destination: InetAddress, protocol: Int, transport: ByteArray, identification: Int): ByteArray =
        if (source.address.size == 4) {
            buildIpv4(source, destination, protocol, transport, identification)
        } else {
            buildIpv6(source, destination, protocol, transport)
        }
}
