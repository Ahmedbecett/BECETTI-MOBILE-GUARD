package com.becetti.mobileguard.service.vpn

import java.io.OutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.channels.SocketChannel
import java.util.TreeMap

/** Why a flow was blocked by the local firewall. */
enum class BlockKind {
    /** DNS name matched the verified/local blocklist. */
    DNS_DOMAIN,

    /** Destination IP matched the blocked-IP set. */
    DESTINATION_IP,

    /** Owning app (UID) is on the user's per-app blocklist. */
    APP_BLOCKED
}

/** One block decision, surfaced to the UI and logged as a local incident. */
data class BlockEvent(
    val kind: BlockKind,
    /** Domain (DNS) or IP literal (IP) that was blocked. */
    val host: String?,
    val destinationIp: String?,
    val destinationPort: Int?,
    /** Resolved package name when the decision came from a per-app rule. */
    val packageName: String?,
    val atMillis: Long = System.currentTimeMillis()
)

/** Live counters shown on the Network Protection screen. */
data class FirewallStats(
    val running: Boolean = false,
    val packetsForwarded: Long = 0,
    val dnsQueriesBlocked: Long = 0,
    val ipBlocked: Long = 0,
    val appBlocked: Long = 0,
    val activeConnections: Int = 0,
    val lastEventAtMillis: Long = 0,
    val lastBlockedHost: String? = null
)

/**
 * Reusable TUN read buffer. The firewall processes packets with base
 * offset 0 inside this array, keeping allocations out of the hot path
 * (segment payloads are copied only where a socket write requires it).
 */
internal class PacketBuffer(val maxPacketSize: Int = 32767) {
    val data: ByteArray = ByteArray(maxPacketSize)

    fun sliceCopy(offset: Int, length: Int): ByteArray = data.copyOfRange(offset, offset + length)
}

/**
 * State for one proxied TCP connection.
 *
 * [clientSeq] is the next sequence number expected from the client
 * (SYN and FIN each consume one number). [serverSeq] is the next
 * sequence number we send towards the client. [pending] holds
 * out-of-order client segments keyed by sequence number.
 *
 * All sequence bookkeeping happens under [lock]; the per-connection
 * server->client worker thread shares it with the main TUN thread.
 */
internal class TcpConnection(
    val clientIp: InetAddress,
    val clientPort: Int,
    val serverIp: InetAddress,
    val serverPort: Int,
    /** Ephemeral local port the protected socket is bound to. */
    val localPort: Int,
    val channel: SocketChannel,
    val socketOut: OutputStream,
    initialClientSeq: Long,
    initialServerSeq: Long,
    val uid: Int = -1
) {
    val lock = Any()
    var clientSeq: Long = initialClientSeq
    var serverSeq: Long = initialServerSeq
    val pending: TreeMap<Long, ByteArray> = TreeMap()
    var pendingFinAt: Long = -1
    var clientFinSeen: Boolean = false
    var serverFinSent: Boolean = false

    @Volatile
    var closed: Boolean = false

    @Volatile
    var lastActivityMillis: Long = System.currentTimeMillis()
}

/** State for one proxied UDP flow (connected DatagramSocket). */
internal class UdpConnection(
    val clientIp: InetAddress,
    val clientPort: Int,
    val serverIp: InetAddress,
    val serverPort: Int,
    val socket: DatagramSocket,
    val uid: Int = -1
) {
    @Volatile
    var closed: Boolean = false

    @Volatile
    var lastActivityMillis: Long = System.currentTimeMillis()
}
