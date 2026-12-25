package com.becetti.mobileguard.core.engine

/**
 * Minimal DNS wire codec for the VPN firewall's DNS filter.
 *
 * Handles standard queries (A/AAAA/ANY) over UDP/TCP port 53 payloads:
 * parses the question name, and synthesises NXDOMAIN responses for blocked
 * names. Everything else (EDNS, compression, additional sections) is passed
 * through untouched when a query is allowed.
 */
object DnsCodec {

    data class Question(val name: String, val type: Int, val endOffset: Int)

    fun isStandardQuery(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): Boolean {
        if (length < 12) return false
        val flags = PacketParser.u16(data, offset + 2)
        val qr = flags and 0x8000 != 0
        val opcode = (flags ushr 11) and 0x0F
        val qdCount = PacketParser.u16(data, offset + 4)
        return !qr && opcode == 0 && qdCount == 1
    }

    /** Parses the single question at offset 12. Returns lowercased dotted name. */
    fun parseQuestion(data: ByteArray, offset: Int = 0): Question? {
        if (data.size - offset < 12) return null
        val (name, nameEnd) = readName(data, offset + 12) ?: return null
        if (nameEnd + 4 > data.size) return null
        val type = PacketParser.u16(data, nameEnd)
        return Question(name = name.lowercase(), type = type, endOffset = nameEnd + 4)
    }

    /**
     * Reads a possibly-compressed DNS name starting at [start].
     * Returns the dotted name (no trailing dot) and the offset right after
     * the name in the original stream (after the first pointer, if any).
     */
    private fun readName(data: ByteArray, start: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var pos = start
        var jumped = false
        var endOffset = -1
        var jumps = 0
        while (true) {
            if (pos >= data.size) return null
            val len = data[pos].toInt() and 0xFF
            when {
                len == 0 -> {
                    if (!jumped) endOffset = pos + 1
                    return labels.joinToString(".") to endOffset
                }
                len and 0xC0 == 0xC0 -> {
                    if (pos + 1 >= data.size) return null
                    val pointer = ((len and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                    if (!jumped) endOffset = pos + 2
                    jumped = true
                    pos = pointer
                    if (++jumps > 10) return null
                }
                len and 0xC0 != 0 -> return null // reserved label types
                else -> {
                    if (pos + 1 + len > data.size) return null
                    labels += String(data, pos + 1, len, Charsets.US_ASCII)
                    pos += 1 + len
                }
            }
        }
    }

    /**
     * Builds an NXDOMAIN response (rcode 3) for a standard query: copies the
     * header + question verbatim, sets QR=1 and RA=1 (RD preserved), zeroes
     * the answer/authority/additional counts (dropping any EDNS OPT record
     * as permitted by RFC 8914 for error responses).
     */
    fun buildNxDomainResponse(query: ByteArray, offset: Int = 0): ByteArray? {
        if (!isStandardQuery(query, offset)) return null
        val question = parseQuestion(query, offset) ?: return null
        val response = query.copyOfRange(offset, question.endOffset)
        val flags = PacketParser.u16(response, 2)
        // QR=1, RD preserved, RA=1, rcode=3 (NXDOMAIN)
        PacketParser.putU16(
            response, 2,
            ((flags and 0x0100) or 0x8000 or 0x0080 or 0x0003)
        )
        PacketParser.putU16(response, 6, 0) // ANCOUNT
        PacketParser.putU16(response, 8, 0) // NSCOUNT
        PacketParser.putU16(response, 10, 0) // ARCOUNT
        return response
    }
}
