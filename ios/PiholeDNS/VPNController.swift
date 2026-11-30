import Foundation
import NetworkExtension

/// Creates/enables the "Pi-hole DNS" VPN configuration and polls the tunnel status.
@MainActor
final class VPNController: ObservableObject {
    @Published var enabled = false
    @Published var status = "Stopped"
    @Published var manualIP = UserDefaults.standard.string(forKey: "manualIP") ?? ""
    @Published var error: String?

    private var manager: NETunnelProviderManager?
    private var timer: Timer?

    private var tunnelBundleID: String { (Bundle.main.bundleIdentifier ?? "com.piholedns.app") + ".tunnel" }

    func load() async {
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = all.first
            enabled = manager?.isOnDemandEnabled ?? false
        } catch {
            self.error = error.localizedDescription
        }
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refreshStatus() }
        }
        refreshStatus()
    }

    /// Enables/disables the tunnel. "Connect on demand" keeps it always on
    /// (also after the device restarts).
    func setEnabled(_ on: Bool) async {
        let m = manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = tunnelBundleID
        proto.serverAddress = "Pi-hole (local network)"
        proto.providerConfiguration = ["manualIP": manualIP]
        m.protocolConfiguration = proto
        m.localizedDescription = "Pi-hole DNS"
        m.isEnabled = on
        m.onDemandRules = [NEOnDemandRuleConnect()]
        m.isOnDemandEnabled = on
        do {
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
            manager = m
            if on {
                try m.connection.startVPNTunnel()
            } else {
                m.connection.stopVPNTunnel()
            }
            enabled = on
            error = nil
        } catch {
            self.error = error.localizedDescription
            enabled = false
        }
    }

    func saveManualIP() async {
        UserDefaults.standard.set(manualIP, forKey: "manualIP")
        if enabled { await setEnabled(true) }
        send("rescan")
    }

    func rescan() { send("rescan") }

    private func refreshStatus() {
        guard let m = manager else { status = "Stopped"; return }
        switch m.connection.status {
        case .connected: send("status")
        case .connecting, .reasserting: status = "Connecting..."
        default: status = "Stopped"
        }
    }

    private func send(_ msg: String) {
        guard let session = manager?.connection as? NETunnelProviderSession,
              session.status == .connected else { return }
        try? session.sendProviderMessage(Data(msg.utf8)) { data in
            guard let data, let text = String(data: data, encoding: .utf8) else { return }
            Task { @MainActor in self.status = text }
        }
    }
}
