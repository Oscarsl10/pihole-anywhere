package com.piholedns

import android.net.LinkProperties
import android.net.Network
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import kotlin.random.Random

/** DNS helpers: Pi-hole detection, queries and IPv4/UDP packets for the tun interface. */
object DnsUtil {

    fun buildQuery(name: String, qtype: Int, qclass: Int, id: Int): ByteArray {
        val out = ByteArrayOutputStream()
        fun u16(v: Int) { out.write((v shr 8) and 0xff); out.write(v and 0xff) }
        u16(id); u16(0x0100); u16(1); u16(0); u16(0); u16(0)
        for (label in name.split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size); out.write(b)
        }
        out.write(0); u16(qtype); u16(qclass)
        return out.toByteArray()
    }

    /** Sends [query] to [server]:53 and returns the response, or null on timeout. */
    fun exchange(
        server: InetAddress, query: ByteArray, network: Network?,
        protect: (DatagramSocket) -> Unit, timeoutMs: Int
    ): ByteArray? = try {
        DatagramSocket().use { s ->
            protect(s)
            network?.bindSocket(s)
            s.soTimeout = timeoutMs
            s.send(DatagramPacket(query, query.size, InetSocketAddress(server, 53)))
            val buf = ByteArray(4096)
            val p = DatagramPacket(buf, buf.size)
            s.receive(p)
            // The response ID must match the query ID
            if (p.length >= 12 && buf[0] == query[0] && buf[1] == query[1]) buf.copyOf(p.length) else null
        }
    } catch (e: Exception) {
        null
    }

    /**
     * True if [ip] is a Pi-hole: it answers CHAOS TXT "version.bind" with
     * "dnsmasq-pi-hole-...". Regular routers do not.
     */
    fun isPihole(ip: InetAddress, network: Network?, protect: (DatagramSocket) -> Unit, timeoutMs: Int = 800): Boolean {
        val q = buildQuery("version.bind", 16, 3, Random.nextInt(1, 0xffff))
        val r = exchange(ip, q, network, protect, timeoutMs) ?: return false
        return String(r, Charsets.ISO_8859_1).contains("pi-hole", ignoreCase = true)
    }

    /** Scans the network's IPv4 subnet (at most a /24) looking for a Pi-hole. */
    fun scanForPihole(network: Network, lp: LinkProperties, protect: (DatagramSocket) -> Unit): InetAddress? {
        val la = lp.linkAddresses.firstOrNull { it.address is Inet4Address } ?: return null
        val prefix = maxOf(la.prefixLength, 24) // at most 254 hosts
        val mask = -1 shl (32 - prefix)
        val base = ByteBuffer.wrap(la.address.address).int and mask
        val hosts = (1 shl (32 - prefix)) - 2

        val pool = Executors.newFixedThreadPool(48)
        val cs = ExecutorCompletionService<InetAddress?>(pool)
        var submitted = 0
        for (i in 1..hosts) {
            val addr = InetAddress.getByAddress(ByteBuffer.allocate(4).putInt(base or i).array())
            if (addr == la.address) continue
            cs.submit { if (isPihole(addr, network, protect, 700)) addr else null }
            submitted++
        }
        try {
            repeat(submitted) {
                val found = cs.take().get()
                if (found != null) return found
            }
        } finally {
            pool.shutdownNow()
        }
        return null
    }

    // ---- EDNS Client Subnet: the device's real IP for Pi-hole ----
    // Behind Docker Desktop every query reaches Pi-hole from the same IP.
    // Adding ECS with the device IP lets Pi-hole show the real client
    // (Pi-hole strips it before forwarding upstream, see "strip-subnet").

    private class Opt(val start: Int, val end: Int, val rdlenPos: Int)
    private class Parsed(val end: Int, val opt: Opt?)

    private fun skipName(b: ByteArray, start: Int): Int {
        var p = start
        while (p < b.size) {
            val len = b[p].toInt() and 0xff
            if (len == 0) return p + 1
            if (len and 0xC0 == 0xC0) return p + 2
            p += 1 + len
        }
        return -1
    }

    private fun parse(b: ByteArray): Parsed? {
        if (b.size < 12) return null
        var p = 12
        repeat(u16(b, 4)) { p = skipName(b, p); if (p < 0) return null; p += 4 }
        var opt: Opt? = null
        val rrs = u16(b, 6) + u16(b, 8) + u16(b, 10)
        val additionalFrom = u16(b, 6) + u16(b, 8)
        for (i in 0 until rrs) {
            val s = p
            p = skipName(b, p)
            if (p < 0 || p + 10 > b.size) return null
            val type = u16(b, p)
            val rdlenPos = p + 8
            p = rdlenPos + 2 + u16(b, rdlenPos)
            if (p > b.size) return null
            if (i >= additionalFrom && type == 41) opt = Opt(s, p, rdlenPos)
        }
        return Parsed(p, opt)
    }

    fun hasOpt(msg: ByteArray): Boolean = parse(msg)?.opt != null

    /** Returns the query with an ECS option (ip/32), or null if it cannot be added or is already present. */
    fun addEcs(query: ByteArray, ip: Inet4Address): ByteArray? {
        val pr = parse(query) ?: return null
        val ecs = byteArrayOf(0, 8, 0, 8, 0, 1, 32, 0) + ip.address   // code=8 len=8 family=1 /32 scope=0
        val out = ByteArrayOutputStream()
        val opt = pr.opt
        if (opt != null) {
            // Leave queries that already carry ECS untouched
            var o = opt.rdlenPos + 2
            while (o + 4 <= opt.end) {
                if (u16(query, o) == 8) return null
                o += 4 + u16(query, o + 2)
            }
            val newLen = u16(query, opt.rdlenPos) + ecs.size
            out.write(query, 0, opt.rdlenPos)
            out.write(newLen shr 8); out.write(newLen and 0xff)
            out.write(query, opt.rdlenPos + 2, opt.end - opt.rdlenPos - 2)
            out.write(ecs)
            out.write(query, opt.end, pr.end - opt.end)
            return out.toByteArray()
        }
        out.write(query, 0, pr.end)
        // New OPT RR: root name, type 41, UDP size 1232, TTL 0, rdlen 12
        out.write(byteArrayOf(0, 0, 41, 0x04, 0xD0.toByte(), 0, 0, 0, 0, 0, ecs.size.toByte()))
        out.write(ecs)
        val r = out.toByteArray()
        val ar = u16(r, 10) + 1
        r[10] = (ar shr 8).toByte(); r[11] = ar.toByte()
        return r
    }

    /** Removes the OPT RR from a response (for clients that did not send one). */
    fun stripOpt(resp: ByteArray): ByteArray {
        val pr = parse(resp) ?: return resp
        val opt = pr.opt ?: return resp
        val r = resp.copyOfRange(0, opt.start) + resp.copyOfRange(opt.end, resp.size)
        val ar = u16(r, 10) - 1
        r[10] = (ar shr 8).toByte(); r[11] = ar.toByte()
        return r
    }

    // ---- IPv4/UDP packets ----

    fun u16(b: ByteArray, off: Int) = ((b[off].toInt() and 0xff) shl 8) or (b[off + 1].toInt() and 0xff)

    /** Builds an IPv4/UDP packet from [fromIp]:[fromPort] to [toIp]:[toPort]. */
    fun udpPacket(fromIp: ByteArray, fromPort: Int, toIp: ByteArray, toPort: Int, payload: ByteArray): ByteArray {
        val total = 20 + 8 + payload.size
        val p = ByteArray(total)
        p[0] = 0x45
        p[2] = (total shr 8).toByte(); p[3] = total.toByte()
        p[6] = 0x40 // Don't fragment
        p[8] = 64   // TTL
        p[9] = 17   // UDP
        System.arraycopy(fromIp, 0, p, 12, 4)
        System.arraycopy(toIp, 0, p, 16, 4)
        var sum = 0
        for (i in 0 until 20 step 2) sum += u16(p, i)
        while (sum shr 16 != 0) sum = (sum and 0xffff) + (sum shr 16)
        val cks = sum.inv() and 0xffff
        p[10] = (cks shr 8).toByte(); p[11] = cks.toByte()

        val udpLen = 8 + payload.size
        p[20] = (fromPort shr 8).toByte(); p[21] = fromPort.toByte()
        p[22] = (toPort shr 8).toByte(); p[23] = toPort.toByte()
        p[24] = (udpLen shr 8).toByte(); p[25] = udpLen.toByte()
        // UDP checksum = 0 (optional over IPv4)
        System.arraycopy(payload, 0, p, 28, payload.size)
        return p
    }
}
