import NetworkExtension
import Network

/// Tunnel that captures DNS ONLY.
///  - Pi-hole found: the system DNS becomes 10.111.222.1 (the tunnel's only
///    route) and every query is forwarded to Pi-hole.
///  - Pi-hole unavailable: the tunnel has no DNS and no routes, so iOS uses the
///    network's default DNS (router / ISP).
final class PacketTunnelProvider: NEPacketTunnelProvider {

    private let forwardQueue = DispatchQueue(label: "dns.forward", attributes: .concurrent)
    private let state = DispatchQueue(label: "dns.state")
    private let monitor = NWPathMonitor()
    private var timer: DispatchSourceTimer?

    // State (only touched on `state`)
    private var pihole: String?
    private var fails = 0
    private var checking = false
    private var lastScan = Date.distantPast
    private var lastWifiIP: String?
    private var status = "Starting..."

    private let checkInterval = 30.0
    private let rescanInterval = 300.0
    private let failsBeforeFallback = 2

    private var manualIP: String? {
        let cfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let s = (cfg?["manualIP"] as? String)?.trimmingCharacters(in: .whitespaces)
        return (s?.isEmpty ?? true) ? nil : s
    }

    // MARK: Lifecycle

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        applySettings(pihole: nil) { [weak self] error in
            completionHandler(error)
            guard let self, error == nil else { return }
            self.readPackets()
            self.monitor.pathUpdateHandler = { [weak self] _ in self?.networkChanged() }
            self.monitor.start(queue: self.state)
            let t = DispatchSource.makeTimerSource(queue: self.state)
            t.schedule(deadline: .now(), repeating: self.checkInterval)
            t.setEventHandler { [weak self] in self?.check() }
            t.resume()
            self.timer = t
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        timer?.cancel(); timer = nil
        monitor.cancel()
        completionHandler()
    }

    /// Messages from the app: "status" -> status text, "rescan" -> search again.
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let msg = String(decoding: messageData, as: UTF8.self)
        state.async {
            if msg == "rescan" { self.lastScan = .distantPast; self.check() }
            completionHandler?(self.status.data(using: .utf8))
        }
    }

    // MARK: Tunnel settings

    private func applySettings(pihole ip: String?, completion: ((Error?) -> Void)? = nil) {
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let v4 = NEIPv4Settings(addresses: [DNSCore.tunAddress], subnetMasks: ["255.255.255.255"])
        if ip != nil {
            v4.includedRoutes = [NEIPv4Route(destinationAddress: DNSCore.virtualDNS, subnetMask: "255.255.255.255")]
            let dns = NEDNSSettings(servers: [DNSCore.virtualDNS])
            dns.matchDomains = [""]   // all queries
            s.dnsSettings = dns
        } else {
            v4.includedRoutes = []    // no DNS of our own: iOS uses the network's default DNS
        }
        s.ipv4Settings = v4
        s.mtu = 1500
        setTunnelNetworkSettings(s) { completion?($0) }
    }

    private func setPihole(_ ip: String?) {   // on `state`
        fails = 0
        if ip != pihole {
            pihole = ip
            applySettings(pihole: ip)
            if let ip { UserDefaults.standard.set(ip, forKey: "last_ip") }
            NSLog("PiholeDNS: Pi-hole -> \(ip ?? "none (default DNS)")")
        }
        status = ip.map { "Using Pi-hole: \($0)" } ?? "Pi-hole unavailable. Using the network's default DNS."
    }

    // MARK: Discovery

    private func networkChanged() {   // on `state`
        let ip = DNSCore.wifiAddress()?.ip
        if ip != lastWifiIP { lastWifiIP = ip; lastScan = .distantPast }
        check()
    }

    private func check() {   // on `state`
        guard !checking else { return }
        checking = true
        let current = pihole
        let candidates = [manualIP, UserDefaults.standard.string(forKey: "last_ip")].compactMap { $0 }
        let scanDue = Date().timeIntervalSince(lastScan) > rescanInterval
        if pihole == nil { status = "Searching for Pi-hole on the network..." }

        DispatchQueue.global(qos: .utility).async {
            var found: String?
            var scanned = false
            if let wifi = DNSCore.wifiAddress() {
                if let c = current, DNSCore.isPihole(c) {
                    found = c
                } else {
                    for c in Set(candidates) where DNSCore.isPihole(c) { found = c; break }
                    if found == nil, scanDue {
                        scanned = true
                        found = DNSCore.scan(ip: wifi.ip, mask: wifi.mask)
                    }
                }
            }
            // No Wi-Fi (mobile data): default DNS
            self.state.async {
                self.checking = false
                if scanned { self.lastScan = Date() }
                self.setPihole(found)
            }
        }
    }

    // MARK: DNS forwarding

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            for (i, p) in packets.enumerated() where protocols[i].int32Value == AF_INET {
                self.handle(Array(p))
            }
            self.readPackets()
        }
    }

    private func handle(_ b: [UInt8]) {
        guard b.count >= 28, b[0] >> 4 == 4, b[9] == 17 else { return }
        let ihl = Int(b[0] & 0x0f) * 4
        guard b.count >= ihl + 8, DNSCore.u16(b, ihl + 2) == 53 else { return }
        let srcIP = Array(b[12..<16])
        let srcPort = DNSCore.u16(b, ihl)
        let end = min(b.count, ihl + DNSCore.u16(b, ihl + 4))
        guard end - (ihl + 8) >= 12 else { return }
        let query = Array(b[(ihl + 8)..<end])

        forwardQueue.async { [weak self] in
            guard let self, let ph = self.state.sync(execute: { self.pihole }) else { return }
            // Device's Wi-Fi IP (ECS) so Pi-hole knows who is asking
            let tagged = DNSCore.wifiAddress().flatMap { DNSCore.addECS(query, ip: $0.ip) }
            if var resp = DNSCore.exchange(server: ph, query: tagged ?? query, timeoutMs: 2000) {
                if tagged != nil && !DNSCore.hasOpt(query) { resp = DNSCore.stripOpt(resp) }
                self.state.async { self.fails = 0 }
                let pkt = DNSCore.udpPacket(from: DNSCore.virtualDNSBytes, fromPort: 53, to: srcIP, toPort: srcPort, payload: resp)
                self.packetFlow.writePackets([Data(pkt)], withProtocols: [NSNumber(value: AF_INET)])
            } else {
                self.state.async {
                    self.fails += 1
                    if self.fails >= self.failsBeforeFallback, self.pihole == ph {
                        self.setPihole(nil)   // fall back to the default DNS
                        self.check()          // and keep looking for Pi-hole
                    }
                }
            }
        }
    }
}
