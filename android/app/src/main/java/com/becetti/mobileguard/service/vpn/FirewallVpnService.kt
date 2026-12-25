package com.becetti.mobileguard.service.vpn

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.becetti.mobileguard.BecettiGuardApp
import com.becetti.mobileguard.MainActivity
import com.becetti.mobileguard.core.engine.DnsCodec
import com.becetti.mobileguard.core.engine.PacketParser
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.SocketTimeoutException
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/**
 * Local VPN firewall (no root, no remote server).
 *
 * Establishes a TUN interface that captures the device's IP traffic,
 * inspects it on-device and either:
 *  - forwards TCP/UDP flows through protected sockets (`protect()` keeps
 *    our own upstream traffic out of the TUN, avoiding loops),
 *  - answers blocked DNS queries locally with NXDOMAIN,
 *  - rejects blocked destinations / blocked apps with RST (TCP) or ICMP
 *    destination-unreachable (UDP).
 *
 * Raw packet bodies never leave the device except as ordinary proxied
 * flows to the destinations the user's apps already chose. DNS *names*
 * are only ever compared against the local ruleset.
 *
 * Honest v1 limits: IP fragmentation is dropped, ICMP echo is not proxied,
 * DNS-over-TCP filtering applies to the first query of a connection.
 */
class FirewallVpnService : VpnService() {

    private val controller: FirewallController
        get() = (application as BecettiGuardApp).firewallController

    private val running = AtomicBoolean(false)
    private val ipIdCounter = AtomicInteger(1)
    private val pendingForwarded = AtomicLong(0)

    @Volatile
    private var tunPfd: ParcelFileDescriptor? = null

    @Volatile
    private var tunIn: FileInputStream? = null

    @Volatile
    private var tunOut: FileOutputStream? = null

    @Volatile
    private var tunThread: Thread? = null

    private val tunLock = Any()
    private val tcpByKey = ConcurrentHashMap<String, TcpConnection>()
    private val udpByKey = ConcurrentHashMap<String, UdpConnection>()

    @Volatile
    private var lastPeriodicMillis: Long = 0

    // ------------------------------------------------------------------
    // Lifecycle
    // ------------------------------------------------------------------

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (running.get()) return START_STICKY
        startForegroundCompat()
        if (!startTunnel()) {
            stopSelf()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    override fun onRevoke() {
        stopTunnel()
        stopSelf()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    private fun startForegroundCompat() {
        val openApp = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification: Notification = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = android.app.NotificationChannel(
                CHANNEL_ID, "BECETTI Firewall", android.app.NotificationManager.IMPORTANCE_LOW
            )
            (getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager)
                .createNotificationChannel(channel)
            Notification.Builder(this, CHANNEL_ID)
                .setContentTitle(controller.notificationTitle)
                .setContentText(controller.notificationText)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(openApp)
                .setOngoing(true)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setContentTitle(controller.notificationTitle)
                .setContentText(controller.notificationText)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(openApp)
                .setOngoing(true)
                .build()
        }
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun startTunnel(): Boolean {
        val builder = Builder()
            .setSession("BECETTI Firewall")
            .setMtu(MTU)
            .addAddress(VIRTUAL_IPV4, 32)
            .addRoute("0.0.0.0", 0)
        try {
            builder.addAddress(VIRTUAL_IPV6, 128)
            builder.addRoute("::", 0)
        } catch (e: Exception) {
            // Some OEM builds reject the IPv6 route: IPv4-only fallback.
            runCatching { builder.addAddress(VIRTUAL_IPV4, 32) }
        }
        // The guard's own (tiny) intel-sync traffic bypasses the tunnel so
        // a stalled tunnel can never deadlock the app's own updates.
        runCatching { builder.addDisallowedApplication(packageName) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { builder.setMetered(false) }
        }
        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            null
        } ?: return false
        tunPfd = pfd
        tunIn = FileInputStream(pfd.fileDescriptor)
        tunOut = FileOutputStream(pfd.fileDescriptor)
        running.set(true)
        controller.setRunning(true)
        tunThread = Thread({ runLoop() }, "becetti-vpn-tun").apply {
            isDaemon = true
            start()
        }
        return true
    }

    private fun stopTunnel() {
        if (!running.getAndSet(false)) {
            // Still make sure the controller reflects the stopped state.
            runCatching { controller.setRunning(false) }
            return
        }
        controller.setRunning(false)
        tcpByKey.values.toList().forEach { closeTcp(it) }
        udpByKey.values.toList().forEach { closeUdp(it) }
        tcpByKey.clear()
        udpByKey.clear()
        runCatching { tunPfd?.close() }
        tunPfd = null
        tunIn = null
        tunOut = null
        tunThread?.interrupt()
        tunThread = null
    }

    // ------------------------------------------------------------------
    // TUN loop
    // ------------------------------------------------------------------

    private fun runLoop() {
        val buffer = PacketBuffer()
        while (running.get()) {
            val n = try {
                tunIn?.read(buffer.data) ?: -1
            } catch (e: IOException) {
                break
            } catch (e: Exception) {
                break
            }
            if (n <= 0) continue
            try {
                handlePacket(buffer.data, n)
            } catch (e: Exception) {
                // One malformed packet must never kill the tunnel.
            }
            maybePeriodicTasks()
        }
        controller.setRunning(false)
    }

    private fun maybePeriodicTasks() {
        val now = System.currentTimeMillis()
        if (now - lastPeriodicMillis < 1000) return
        lastPeriodicMillis = now
        val forwarded = pendingForwarded.getAndSet(0)
        controller.addForwarded(forwarded, tcpByKey.size + udpByKey.size)
        tcpByKey.values.forEach { conn ->
            if (now - conn.lastActivityMillis > TCP_IDLE_TIMEOUT_MS) closeTcp(conn)
        }
        udpByKey.values.forEach { conn ->
            if (now - conn.lastActivityMillis > UDP_IDLE_TIMEOUT_MS) closeUdp(conn)
        }
    }

    private fun handlePacket(data: ByteArray, length: Int) {
        val ip = PacketParser.parseIp(data, 0, length) ?: return
        when (ip.protocol) {
            PacketParser.IPPROTO_TCP -> handleTcp(data, ip)
            PacketParser.IPPROTO_UDP -> handleUdp(data, ip)
            else -> Unit // ICMP / ICMPv6 echo etc.: dropped by design (v1).
        }
    }

    private fun writeToTun(packet: ByteArray) {
        synchronized(tunLock) {
            try {
                tunOut?.write(packet)
            } catch (e: Exception) {
                // Tunnel closing: writes race with stopTunnel; ignore.
            }
        }
    }

    private fun nextIpId(): Int = ipIdCounter.getAndIncrement() and 0xFFFF

    // ------------------------------------------------------------------
    // TCP
    // ------------------------------------------------------------------

    private fun handleTcp(data: ByteArray, ip: PacketParser.ParsedIp) {
        val tcp = PacketParser.parseTcp(data, ip) ?: return
        val key = flowKey(ip.source, tcp.sourcePort, ip.destination, tcp.destinationPort)

        if (tcp.hasSyn && !tcp.hasAck) {
            val existing = tcpByKey[key]
            if (existing != null && !existing.closed) {
                // Retransmitted SYN: resend our SYN-ACK.
                synchronized(existing.lock) {
                    if (!existing.closed) {
                        sendSegment(
                            existing.serverIp, existing.clientIp,
                            existing.serverPort, existing.clientPort,
                            sequence = (existing.serverSeq - 1) and 0xFFFF_FFFFL,
                            acknowledgment = existing.clientSeq,
                            flags = PacketParser.FLAG_SYN or PacketParser.FLAG_ACK,
                            payload = ByteArray(0)
                        )
                    }
                }
                return
            }
            createTcpConnection(data, ip, tcp, key)
            return
        }

        val conn = tcpByKey[key] ?: run {
            // Continuation for an unknown flow: tell the client it is gone.
            sendRst(ip, tcp)
            return
        }
        if (conn.closed) {
            sendRst(ip, tcp)
            return
        }
        conn.lastActivityMillis = System.currentTimeMillis()
        if (tcp.hasRst) {
            closeTcp(conn)
            return
        }
        // DNS-over-TCP (port 53): inspect the first query of the flow.
        if (conn.serverPort == 53 && tcp.payloadLength >= 2 && tcp.hasPsh) {
            val qname = extractTcpDnsName(data, tcp)
            if (qname != null && controller.rules.isDomainBlocked(qname)) {
                controller.onBlockEvent(
                    BlockEvent(BlockKind.DNS_DOMAIN, qname, ip.destination.hostAddress, 53, null)
                )
                sendRst(ip, tcp)
                closeTcp(conn)
                return
            }
        }
        feedFromClient(conn, tcp, data)
    }

    private fun createTcpConnection(
        data: ByteArray,
        ip: PacketParser.ParsedIp,
        tcp: PacketParser.ParsedTcp,
        key: String
    ) {
        if (controller.rules.isIpBlocked(ip.destination)) {
            controller.onBlockEvent(
                BlockEvent(
                    BlockKind.DESTINATION_IP, ip.destination.hostAddress,
                    ip.destination.hostAddress, tcp.destinationPort, null
                )
            )
            sendRst(ip, tcp)
            return
        }
        val uid = lookupUid(ip, tcp)
        if (uid >= 0 && controller.isUidBlocked(uid)) {
            controller.onBlockEvent(
                BlockEvent(
                    BlockKind.APP_BLOCKED, ip.destination.hostAddress,
                    ip.destination.hostAddress, tcp.destinationPort,
                    controller.packageForUid(uid)
                )
            )
            sendRst(ip, tcp)
            return
        }
        val channel = openTcpChannel(ip.destination, tcp.destinationPort) ?: run {
            sendRst(ip, tcp)
            return
        }
        val localPort = channel.socket().localPort
        val serverInitSeq = Random.nextLong(0, 0x1_0000_0000L)
        val conn = TcpConnection(
            clientIp = ip.source,
            clientPort = tcp.sourcePort,
            serverIp = ip.destination,
            serverPort = tcp.destinationPort,
            localPort = localPort,
            channel = channel,
            socketOut = channel.socket().getOutputStream(),
            initialClientSeq = (tcp.sequence + 1) and 0xFFFF_FFFFL,
            initialServerSeq = (serverInitSeq + 1) and 0xFFFF_FFFFL,
            uid = uid
        )
        conn.lastActivityMillis = System.currentTimeMillis()
        tcpByKey[key] = conn
        // SYN-ACK towards the client.
        sendSegment(
            ip.destination, ip.source,
            tcp.destinationPort, tcp.sourcePort,
            sequence = serverInitSeq,
            acknowledgment = conn.clientSeqSnapshot(),
            flags = PacketParser.FLAG_SYN or PacketParser.FLAG_ACK,
            payload = ByteArray(0)
        )
        Thread({ tcpServerToClient(conn, key) }, "becetti-vpn-tcp-up").apply {
            isDaemon = true
            start()
        }
    }

    private fun TcpConnection.clientSeqSnapshot(): Long = synchronized(lock) { clientSeq }

    /**
     * Feeds a client segment into the ordered byte stream. Payloads are
     * written to the protected socket in sequence order; small reordering
     * across TUN reads is tolerated via [TcpConnection.pending].
     */
    private fun feedFromClient(conn: TcpConnection, tcp: PacketParser.ParsedTcp, data: ByteArray) {
        try {
            synchronized(conn.lock) {
                val payloadLength = tcp.payloadLength
                val payload = if (payloadLength > 0) {
                    data.copyOfRange(tcp.payloadOffset, tcp.payloadOffset + payloadLength)
                } else {
                    ByteArray(0)
                }
                val segSeq = tcp.sequence
                val endSeq = (segSeq + payloadLength) and 0xFFFF_FFFFL
                when {
                    sequenceBefore(endSeq, conn.clientSeq) || endSeq == conn.clientSeq -> {
                        // Pure retransmission of already-forwarded bytes.
                    }
                    !sequenceBefore(conn.clientSeq, segSeq) -> {
                        // segSeq <= clientSeq: trim the already-seen prefix.
                        val skip = (conn.clientSeq - segSeq).toInt()
                        if (skip < payload.size) {
                            writePayloadLocked(conn, payload, skip, payload.size - skip)
                            conn.clientSeq = (conn.clientSeq + (payload.size - skip)) and 0xFFFF_FFFFL
                        }
                        drainPendingLocked(conn)
                    }
                    else -> {
                        // Future segment: park it (bounded) until the gap fills.
                        val gap = segSeq - conn.clientSeq
                        if (payload.isNotEmpty() && gap in 1L..262144L) {
                            conn.pending[segSeq] = payload
                        }
                    }
                }
                if (tcp.hasFin) {
                    when {
                        endSeq == conn.clientSeq -> {
                            conn.clientSeq = (conn.clientSeq + 1) and 0xFFFF_FFFFL
                            conn.clientFinSeen = true
                            sendAckLocked(conn)
                        }
                        sequenceBefore(conn.clientSeq, endSeq) -> conn.pendingFinAt = endSeq
                        conn.clientFinSeen -> sendAckLocked(conn)
                    }
                }
            }
        } catch (e: Exception) {
            closeTcp(conn)
        }
        conn.lastActivityMillis = System.currentTimeMillis()
    }

    /** Wrap-aware "a is strictly before b" for 32-bit sequence numbers. */
    private fun sequenceBefore(a: Long, b: Long): Boolean {
        val diff = (a - b) and 0xFFFF_FFFFL
        return diff in 1 until 0x8000_0000L
    }

    private fun drainPendingLocked(conn: TcpConnection) {
        while (true) {
            val first = conn.pending.firstEntry() ?: break
            val seq = first.key
            if (sequenceBefore(conn.clientSeq, seq)) break
            val payload = first.value
            val skip = if (sequenceBefore(seq, conn.clientSeq)) (conn.clientSeq - seq).toInt() else 0
            if (skip < payload.size) {
                writePayloadLocked(conn, payload, skip, payload.size - skip)
                conn.clientSeq = (conn.clientSeq + (payload.size - skip)) and 0xFFFF_FFFFL
            }
            conn.pending.pollFirstEntry()
            if (conn.pendingFinAt >= 0 && conn.pendingFinAt == conn.clientSeq) {
                conn.clientSeq = (conn.clientSeq + 1) and 0xFFFF_FFFFL
                conn.clientFinSeen = true
                conn.pendingFinAt = -1
                sendAckLocked(conn)
            }
        }
    }

    private fun writePayloadLocked(conn: TcpConnection, payload: ByteArray, offset: Int, length: Int) {
        conn.socketOut.write(payload, offset, length)
        conn.socketOut.flush()
    }

    private fun sendAckLocked(conn: TcpConnection) {
        sendSegment(
            conn.serverIp, conn.clientIp, conn.serverPort, conn.clientPort,
            sequence = conn.serverSeq,
            acknowledgment = conn.clientSeq,
            flags = PacketParser.FLAG_ACK,
            payload = ByteArray(0)
        )
    }

    private fun sendSegment(
        source: InetAddress,
        destination: InetAddress,
        sourcePort: Int,
        destinationPort: Int,
        sequence: Long,
        acknowledgment: Long,
        flags: Int,
        payload: ByteArray
    ) {
        val segment = PacketParser.buildTcpSegment(
            source, destination, sourcePort, destinationPort,
            sequence and 0xFFFF_FFFFL, acknowledgment and 0xFFFF_FFFFL,
            flags, payload
        )
        writeToTun(
            PacketParser.wrapIp(source, destination, PacketParser.IPPROTO_TCP, segment, nextIpId())
        )
    }

    private fun sendRst(ip: PacketParser.ParsedIp, tcp: PacketParser.ParsedTcp) {
        var consumed = tcp.sequence + tcp.payloadLength.toLong()
        if (tcp.hasSyn || tcp.hasFin) consumed += 1
        sendSegment(
            ip.destination, ip.source,
            tcp.destinationPort, tcp.sourcePort,
            sequence = tcp.acknowledgment,
            acknowledgment = consumed,
            flags = PacketParser.FLAG_RST or PacketParser.FLAG_ACK,
            payload = ByteArray(0)
        )
    }

    private fun extractTcpDnsName(data: ByteArray, tcp: PacketParser.ParsedTcp): String? {
        if (tcp.payloadLength < 2) return null
        val off = tcp.payloadOffset
        val msgLen = PacketParser.u16(data, off)
        if (msgLen + 2 != tcp.payloadLength) return null
        if (!DnsCodec.isStandardQuery(data, off + 2, msgLen)) return null
        return DnsCodec.parseQuestion(data, off + 2)?.name
    }

    private fun tcpServerToClient(conn: TcpConnection, key: String) {
        val receiveBuffer = ByteArray(MAX_SEGMENT_PAYLOAD)
        try {
            val socket = conn.channel.socket()
            socket.soTimeout = 500
            val input = socket.getInputStream()
            while (running.get() && !conn.closed) {
                val n = try {
                    input.read(receiveBuffer)
                } catch (e: SocketTimeoutException) {
                    continue
                }
                if (n < 0) break
                if (n == 0) continue
                var offset = 0
                while (offset < n) {
                    val chunk = minOf(MAX_SEGMENT_PAYLOAD, n - offset)
                    val seq: Long
                    val ack: Long
                    synchronized(conn.lock) {
                        seq = conn.serverSeq
                        conn.serverSeq = (conn.serverSeq + chunk) and 0xFFFF_FFFFL
                        ack = conn.clientSeq
                    }
                    sendSegment(
                        conn.serverIp, conn.clientIp, conn.serverPort, conn.clientPort,
                        sequence = seq,
                        acknowledgment = ack,
                        flags = PacketParser.FLAG_PSH or PacketParser.FLAG_ACK,
                        payload = receiveBuffer.copyOfRange(offset, offset + chunk)
                    )
                    pendingForwarded.incrementAndGet()
                    conn.lastActivityMillis = System.currentTimeMillis()
                    offset += chunk
                }
            }
        } catch (e: Exception) {
            // Fall through to FIN/close below.
        }
        // Server closed its side (or the flow died): FIN towards the client.
        val shouldSendFin: Boolean
        synchronized(conn.lock) {
            shouldSendFin = !conn.serverFinSent && !conn.closed
            if (shouldSendFin) {
                conn.serverFinSent = true
                conn.serverSeq = (conn.serverSeq + 1) and 0xFFFF_FFFFL
            }
        }
        if (shouldSendFin) {
            sendSegment(
                conn.serverIp, conn.clientIp, conn.serverPort, conn.clientPort,
                sequence = (conn.serverSeq - 1) and 0xFFFF_FFFFL,
                acknowledgment = conn.clientSeqSnapshot(),
                flags = PacketParser.FLAG_FIN or PacketParser.FLAG_ACK,
                payload = ByteArray(0)
            )
        }
        closeTcp(conn)
    }

    private fun openTcpChannel(serverIp: InetAddress, serverPort: Int): SocketChannel? {
        var channel: SocketChannel? = null
        try {
            channel = SocketChannel.open()
            // The upstream socket must bypass our own TUN interface.
            protect(channel.socket())
            channel.configureBlocking(false)
            val address = InetSocketAddress(serverIp, serverPort)
            if (!channel.connect(address)) {
                val selector = Selector.open()
                try {
                    channel.register(selector, SelectionKey.OP_CONNECT)
                    val deadline = System.currentTimeMillis() + CONNECT_TIMEOUT_MS
                    var connected = false
                    while (System.currentTimeMillis() < deadline && running.get()) {
                        if (channel.finishConnect()) {
                            connected = true
                            break
                        }
                        if (selector.select(200) > 0 && channel.finishConnect()) {
                            connected = true
                            break
                        }
                    }
                    if (!connected) {
                        runCatching { channel.close() }
                        return null
                    }
                } finally {
                    selector.close()
                }
            }
            channel.configureBlocking(true)
            channel.socket().tcpNoDelay = true
            return channel
        } catch (e: Exception) {
            runCatching { channel?.close() }
            return null
        }
    }

    private fun closeTcp(conn: TcpConnection) {
        synchronized(conn.lock) {
            if (conn.closed) return
            conn.closed = true
        }
        tcpByKey.entries.removeIf { it.value === conn }
        runCatching { conn.channel.close() }
    }

    // ------------------------------------------------------------------
    // UDP
    // ------------------------------------------------------------------

    private fun handleUdp(data: ByteArray, ip: PacketParser.ParsedIp) {
        val udp = PacketParser.parseUdp(data, ip) ?: return

        // DNS filter: answer locally with NXDOMAIN for blocked names.
        if (udp.destinationPort == 53 &&
            DnsCodec.isStandardQuery(data, udp.payloadOffset, udp.payloadLength)
        ) {
            val question = DnsCodec.parseQuestion(data, udp.payloadOffset)
            if (question != null && controller.rules.isDomainBlocked(question.name)) {
                val response = DnsCodec.buildNxDomainResponse(data, udp.payloadOffset)
                if (response != null) {
                    val datagram = PacketParser.buildUdpDatagram(
                        ip.destination, ip.source, 53, udp.sourcePort, response
                    )
                    writeToTun(
                        PacketParser.wrapIp(
                            ip.destination, ip.source, PacketParser.IPPROTO_UDP, datagram, nextIpId()
                        )
                    )
                    pendingForwarded.incrementAndGet()
                }
                controller.onBlockEvent(
                    BlockEvent(BlockKind.DNS_DOMAIN, question.name, ip.destination.hostAddress, 53, null)
                )
                return
            }
        }

        val key = flowKey(ip.source, udp.sourcePort, ip.destination, udp.destinationPort)
        var conn = udpByKey[key]
        if (conn == null || conn.closed) {
            conn = createUdpConnection(ip, udp, key) ?: return
        }
        conn.lastActivityMillis = System.currentTimeMillis()
        try {
            val packet = DatagramPacket(
                data, udp.payloadOffset, udp.payloadLength,
                ip.destination, udp.destinationPort
            )
            conn.socket.send(packet)
            pendingForwarded.incrementAndGet()
        } catch (e: PortUnreachableException) {
            sendPortUnreachable(conn.clientIp, conn.serverIp, conn.clientPort, conn.serverPort)
            closeUdp(conn)
        } catch (e: Exception) {
            // Transient socket errors: drop this datagram only.
        }
    }

    private fun createUdpConnection(
        ip: PacketParser.ParsedIp,
        udp: PacketParser.ParsedUdp,
        key: String
    ): UdpConnection? {
        if (controller.rules.isIpBlocked(ip.destination)) {
            controller.onBlockEvent(
                BlockEvent(
                    BlockKind.DESTINATION_IP, ip.destination.hostAddress,
                    ip.destination.hostAddress, udp.destinationPort, null
                )
            )
            sendPortUnreachable(ip.source, ip.destination, udp.sourcePort, udp.destinationPort)
            return null
        }
        val uid = lookupUid(ip, udp.sourcePort, udp.destinationPort, PacketParser.IPPROTO_UDP)
        if (uid >= 0 && controller.isUidBlocked(uid)) {
            controller.onBlockEvent(
                BlockEvent(
                    BlockKind.APP_BLOCKED, ip.destination.hostAddress,
                    ip.destination.hostAddress, udp.destinationPort,
                    controller.packageForUid(uid)
                )
            )
            sendPortUnreachable(ip.source, ip.destination, udp.sourcePort, udp.destinationPort)
            return null
        }
        val socket = try {
            DatagramSocket().apply {
                bind(InetSocketAddress(0))
                protect(this)
                connect(ip.destination, udp.destinationPort)
                soTimeout = 1000
            }
        } catch (e: Exception) {
            return null
        }
        val conn = UdpConnection(
            clientIp = ip.source,
            clientPort = udp.sourcePort,
            serverIp = ip.destination,
            serverPort = udp.destinationPort,
            socket = socket,
            uid = uid
        )
        conn.lastActivityMillis = System.currentTimeMillis()
        udpByKey[key] = conn
        Thread({ udpServerToClient(conn, key) }, "becetti-vpn-udp-up").apply {
            isDaemon = true
            start()
        }
        return conn
    }

    private fun udpServerToClient(conn: UdpConnection, key: String) {
        val buffer = ByteArray(4096)
        while (running.get() && !conn.closed) {
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                conn.socket.receive(packet)
            } catch (e: SocketTimeoutException) {
                continue
            } catch (e: PortUnreachableException) {
                // Connected UDP: ICMP port-unreachable from the server.
                sendPortUnreachable(conn.clientIp, conn.serverIp, conn.clientPort, conn.serverPort)
                break
            } catch (e: Exception) {
                break
            }
            if (packet.length <= 0) continue
            val payload = packet.data.copyOfRange(0, packet.length)
            val datagram = PacketParser.buildUdpDatagram(
                conn.serverIp, conn.clientIp, conn.serverPort, conn.clientPort, payload
            )
            writeToTun(
                PacketParser.wrapIp(
                    conn.serverIp, conn.clientIp, PacketParser.IPPROTO_UDP, datagram, nextIpId()
                )
            )
            pendingForwarded.incrementAndGet()
            conn.lastActivityMillis = System.currentTimeMillis()
        }
        closeUdp(conn)
    }

    private fun closeUdp(conn: UdpConnection) {
        if (conn.closed) return
        conn.closed = true
        udpByKey.entries.removeIf { it.value === conn }
        runCatching { conn.socket.close() }
    }

    /**
     * ICMP destination-unreachable / port-unreachable towards the client
     * (IPv4 only; IPv6 flows simply time out, which apps already handle).
     */
    private fun sendPortUnreachable(
        clientIp: InetAddress,
        serverIp: InetAddress,
        clientPort: Int,
        serverPort: Int
    ) {
        if (clientIp.address.size != 4 || serverIp.address.size != 4) return
        val quote = ByteArray(28)
        quote[0] = 0x45
        PacketParser.putU16(quote, 2, 28)
        quote[8] = 64
        quote[9] = PacketParser.IPPROTO_UDP.toByte()
        System.arraycopy(serverIp.address, 0, quote, 12, 4)
        System.arraycopy(clientIp.address, 0, quote, 16, 4)
        PacketParser.putU16(quote, 20, serverPort)
        PacketParser.putU16(quote, 22, clientPort)
        PacketParser.putU16(quote, 24, 8)
        val icmp = ByteArray(8 + quote.size)
        icmp[0] = 3 // destination unreachable
        icmp[1] = 3 // port unreachable
        System.arraycopy(quote, 0, icmp, 8, quote.size)
        PacketParser.putU16(icmp, 2, PacketParser.internetChecksum(icmp))
        writeToTun(
            PacketParser.wrapIp(serverIp, clientIp, PacketParser.IPPROTO_ICMP, icmp, nextIpId())
        )
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private fun flowKey(
        clientIp: InetAddress, clientPort: Int,
        serverIp: InetAddress, serverPort: Int
    ): String = "${clientIp.hostAddress}:$clientPort>${serverIp.hostAddress}:$serverPort"

    private fun lookupUid(ip: PacketParser.ParsedIp, tcp: PacketParser.ParsedTcp): Int =
        lookupUid(ip, tcp.sourcePort, tcp.destinationPort, PacketParser.IPPROTO_TCP)

    private fun lookupUid(
        ip: PacketParser.ParsedIp,
        sourcePort: Int,
        destinationPort: Int,
        protocol: Int
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        // getConnectionOwnerUid (API 29+) is not reliably present in compile
        // stubs across OEM SDKs, so resolve it reflectively (same approach
        // mature open-source firewalls use). Cached after first lookup.
        val method = ownerUidMethod ?: return -1
        return try {
            method.invoke(this, protocol, ip.source, sourcePort, ip.destination, destinationPort) as? Int
                ?: -1
        } catch (e: Exception) {
            -1
        }
    }

    private val ownerUidMethod: java.lang.reflect.Method? by lazy {
        try {
            VpnService::class.java.getMethod(
                "getConnectionOwnerUid",
                java.lang.Integer.TYPE,
                InetAddress::class.java,
                java.lang.Integer.TYPE,
                InetAddress::class.java,
                java.lang.Integer.TYPE
            )
        } catch (e: Exception) {
            null
        }
    }

    companion object {
        private const val CHANNEL_ID = "becetti_firewall"
        private const val NOTIF_ID = 1001
        private const val MTU = 1500
        private const val VIRTUAL_IPV4 = "10.111.0.2"
        private const val VIRTUAL_IPV6 = "fd00:bece77::2"
        private const val MAX_SEGMENT_PAYLOAD = 1400
        private const val CONNECT_TIMEOUT_MS = 10_000L
        private const val TCP_IDLE_TIMEOUT_MS = 120_000L
        private const val UDP_IDLE_TIMEOUT_MS = 60_000L

        fun start(context: Context) {
            val intent = Intent(context, FirewallVpnService::class.java)
            context.startService(intent)
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, FirewallVpnService::class.java))
        }
    }
}
