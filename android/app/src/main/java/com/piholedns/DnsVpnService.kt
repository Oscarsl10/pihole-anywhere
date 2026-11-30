package com.piholedns

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Local VPN that captures DNS ONLY:
 *  - The system uses the virtual IP 10.111.222.1 as its DNS server (the tunnel's only route).
 *  - Each query is forwarded to Pi-hole when it is reachable; otherwise to the
 *    network's default DNS (the one handed out by the router via DHCP).
 *  - All other traffic bypasses the tunnel.
 */
class DnsVpnService : VpnService() {

    companion object {
        private const val TAG = "PiholeDns"
        const val ACTION_STOP = "com.piholedns.STOP"
        const val ACTION_RESCAN = "com.piholedns.RESCAN"
        const val VIRTUAL_DNS = "10.111.222.1"
        const val TUN_ADDR = "10.111.222.2"

        private const val CHECK_SECONDS = 30L
        private const val RESCAN_MINUTES = 5L
        private const val FAILS_BEFORE_FALLBACK = 2

        @Volatile var running = false
        @Volatile var status = "Stopped"

        fun prefs(ctx: Context) = ctx.getSharedPreferences("piholedns", Context.MODE_PRIVATE)
    }

    private val virtualDns = InetAddress.getByName(VIRTUAL_DNS).address
    private val protectFn: (DatagramSocket) -> Unit = { protect(it) }

    private var tun: ParcelFileDescriptor? = null
    private var out: FileOutputStream? = null
    private var reader: Thread? = null
    private var workers = Executors.newFixedThreadPool(8)
    private var scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()

    private lateinit var cm: ConnectivityManager
    private val networks = ConcurrentHashMap<Network, Pair<NetworkCapabilities?, LinkProperties?>>()
    private var callback: ConnectivityManager.NetworkCallback? = null

    @Volatile private var pihole: InetAddress? = null
    private val piholeFails = AtomicInteger(0)
    private val checking = AtomicBoolean(false)
    @Volatile private var lastScanAt = 0L
    @Volatile private var lastScanNet: Network? = null

    // ---------------- Lifecycle ----------------

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> { stopVpn(); stopSelf(); return START_NOT_STICKY }
            ACTION_RESCAN -> { lastScanAt = 0; pihole = null; scheduleCheck(); return START_STICKY }
        }
        // Normal start, or started by "Always-on VPN" (action android.net.VpnService)
        if (!running) startVpn()
        return START_STICKY
    }

    override fun onRevoke() { stopVpn(); super.onRevoke() }

    override fun onDestroy() { stopVpn(); super.onDestroy() }

    private fun startVpn() {
        cm = getSystemService(ConnectivityManager::class.java)
        if (workers.isShutdown) workers = Executors.newFixedThreadPool(8)
        if (scheduler.isShutdown) scheduler = Executors.newSingleThreadScheduledExecutor()

        val configure = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val builder = Builder()
            .setSession("Pi-hole DNS")
            .addAddress(TUN_ADDR, 32)
            .addDnsServer(VIRTUAL_DNS)
            .addRoute(VIRTUAL_DNS, 32)
            .setMtu(1500)
            .setBlocking(true)
            .setConfigureIntent(configure)
            // Everything except the virtual DNS goes out directly (without this,
            // Android blocks IPv6 for the whole device while the VPN is up).
            .allowFamily(OsConstants.AF_INET)
            .allowFamily(OsConstants.AF_INET6)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)

        val pfd = builder.establish()
        if (pfd == null) { status = "VPN permission missing: open the app"; return }
        tun = pfd
        out = FileOutputStream(pfd.fileDescriptor)
        running = true
        prefs(this).edit().putBoolean("enabled", true).apply()

        registerNetworks()
        reader = Thread(::readLoop, "dns-tun-reader").also { it.start() }
        scheduler.scheduleWithFixedDelay(::check, 0, CHECK_SECONDS, TimeUnit.SECONDS)
        Log.i(TAG, "DNS VPN started")
    }

    private fun stopVpn() {
        if (!running && tun == null) return
        running = false
        callback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        callback = null
        scheduler.shutdownNow()
        workers.shutdownNow()
        runCatching { tun?.close() }
        tun = null; out = null
        reader?.interrupt(); reader = null
        status = "Stopped"
        Log.i(TAG, "DNS VPN stopped")
    }

    // ---------------- Networks ----------------

    private fun registerNetworks() {
        // NetworkRequest excludes VPNs by default: we only see physical networks.
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) {
                val old = networks[n]
                networks[n] = caps to old?.second
                if (old?.first == null) onNetworksChanged()
            }
            override fun onLinkPropertiesChanged(n: Network, lp: LinkProperties) {
                val old = networks[n]
                networks[n] = old?.first to lp
                if (old?.second?.linkAddresses != lp.linkAddresses) onNetworksChanged()
            }
            override fun onLost(n: Network) { networks.remove(n); onNetworksChanged() }
        }
        cm.registerNetworkCallback(req, cb)
        callback = cb
    }

    private fun onNetworksChanged() {
        underlying()?.let { setUnderlyingNetworks(arrayOf(it.first)) }
        scheduleCheck()
    }

    private fun isLan(caps: NetworkCapabilities?) = caps != null &&
        (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))

    /** Preferred physical network: Wi-Fi/Ethernet, otherwise mobile data. */
    private fun underlying(): Triple<Network, NetworkCapabilities?, LinkProperties?>? {
        val all = networks.entries.map { Triple(it.key, it.value.first, it.value.second) }
        return all.firstOrNull { isLan(it.second) } ?: all.firstOrNull()
    }

    // ---------------- Pi-hole discovery ----------------

    private fun scheduleCheck() {
        if (running) runCatching { scheduler.execute(::check) }
    }

    private fun check() {
        if (!running || !checking.compareAndSet(false, true)) return
        try {
            val u = underlying()
            if (u == null) { setPihole(null, "No connection"); return }
            val (net, caps, lp) = u
            if (!isLan(caps)) { setPihole(null, null); return }  // mobile data: no Pi-hole there

            // 1) Is the current Pi-hole still alive?
            pihole?.let { if (DnsUtil.isPihole(it, net, protectFn)) { piholeFails.set(0); publish(); return } }

            // 2) Manual IP or the last known one
            val p = prefs(this)
            val candidates = listOfNotNull(
                p.getString("manual_ip", null)?.trim()?.takeIf { it.isNotEmpty() },
                p.getString("last_ip", null)
            ).distinct()
            for (c in candidates) {
                val ip = runCatching { InetAddress.getByName(c) }.getOrNull() ?: continue
                if (DnsUtil.isPihole(ip, net, protectFn)) { found(ip); return }
            }

            // 3) Scan the subnet (right away on a network change, otherwise every RESCAN_MINUTES)
            val now = System.currentTimeMillis()
            if (lp != null && (net != lastScanNet || now - lastScanAt > TimeUnit.MINUTES.toMillis(RESCAN_MINUTES))) {
                status = "Searching for Pi-hole on the network..."
                lastScanNet = net; lastScanAt = now
                val ip = DnsUtil.scanForPihole(net, lp, protectFn)
                if (ip != null) { found(ip); return }
            }
            setPihole(null, null)
        } catch (e: Exception) {
            Log.w(TAG, "check", e)
        } finally {
            checking.set(false)
        }
    }

    private fun found(ip: InetAddress) {
        prefs(this).edit().putString("last_ip", ip.hostAddress).apply()
        setPihole(ip, null)
    }

    private fun setPihole(ip: InetAddress?, reason: String?) {
        if (pihole != ip) Log.i(TAG, "Pi-hole -> ${ip?.hostAddress ?: "none (default DNS)"}")
        pihole = ip
        piholeFails.set(0)
        publish(reason)
    }

    private fun publish(reason: String? = null) {
        val ph = pihole
        status = when {
            reason != null -> reason
            ph != null -> "Using Pi-hole: ${ph.hostAddress}"
            else -> {
                val d = underlying()?.third?.dnsServers?.joinToString { it.hostAddress ?: "" }
                "Pi-hole unavailable. Using default DNS: ${d.takeUnless { it.isNullOrEmpty() } ?: "-"}"
            }
        }
    }

    // ---------------- DNS forwarding ----------------

    private fun readLoop() {
        val input = FileInputStream(tun?.fileDescriptor ?: return)
        val buf = ByteArray(32767)
        while (running) {
            val n = try { input.read(buf) } catch (e: Exception) { break }
            if (n < 28) continue
            if ((buf[0].toInt() shr 4) and 0xf != 4) continue      // IPv4 only
            if (buf[9].toInt() != 17) continue                     // UDP only
            val ihl = (buf[0].toInt() and 0xf) * 4
            if (n < ihl + 8 || DnsUtil.u16(buf, ihl + 2) != 53) continue
            val srcIp = buf.copyOfRange(12, 16)
            val srcPort = DnsUtil.u16(buf, ihl)
            val udpLen = DnsUtil.u16(buf, ihl + 4)
            val payload = buf.copyOfRange(ihl + 8, minOf(n, ihl + udpLen))
            if (payload.size < 12) continue
            runCatching { workers.execute { handleQuery(srcIp, srcPort, payload) } }
        }
    }

    private fun handleQuery(srcIp: ByteArray, srcPort: Int, query: ByteArray) {
        val u = underlying()
        val net = u?.first
        var resp: ByteArray? = null

        val ph = pihole
        if (ph != null) {
            // Attach the device's Wi-Fi IP (ECS) so Pi-hole knows who is asking
            val myIp = u?.third?.linkAddresses?.map { it.address }?.firstOrNull { it is Inet4Address } as Inet4Address?
            val tagged = myIp?.let { DnsUtil.addEcs(query, it) }
            resp = DnsUtil.exchange(ph, tagged ?: query, net, protectFn, 2000)
            if (resp != null && tagged != null && !DnsUtil.hasOpt(query)) resp = DnsUtil.stripOpt(resp)
            if (resp == null) {
                if (piholeFails.incrementAndGet() >= FAILS_BEFORE_FALLBACK && pihole == ph) {
                    setPihole(null, null)   // switch to the default DNS
                    scheduleCheck()         // and look for Pi-hole again
                }
            } else {
                piholeFails.set(0)
            }
        }

        if (resp == null) {
            // Default DNS of the physical network (router / ISP)
            val defaults = u?.third?.dnsServers.orEmpty()
            for (d in defaults) {
                resp = DnsUtil.exchange(d, query, net, protectFn, 2500)
                if (resp != null) break
            }
        }

        if (resp != null) {
            val pkt = DnsUtil.udpPacket(virtualDns, 53, srcIp, srcPort, resp)
            val o = out ?: return
            synchronized(o) { runCatching { o.write(pkt) } }
        }
    }
}
