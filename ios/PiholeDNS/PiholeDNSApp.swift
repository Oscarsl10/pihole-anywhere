import SwiftUI

@main
struct PiholeDNSApp: App {
    @StateObject private var vpn = VPNController()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(vpn)
                .task { await vpn.load() }
        }
    }
}

struct ContentView: View {
    @EnvironmentObject var vpn: VPNController

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle("Use Pi-hole", isOn: Binding(
                        get: { vpn.enabled },
                        set: { on in Task { await vpn.setEnabled(on) } }
                    ))
                    Text(vpn.status).font(.callout)
                    if let e = vpn.error { Text(e).font(.footnote).foregroundStyle(.red) }
                    Button("Search for Pi-hole now") { vpn.rescan() }
                }
                Section {
                    TextField("e.g. 192.168.1.10", text: $vpn.manualIP)
                        .keyboardType(.decimalPad)
                    Button("Save IP") { Task { await vpn.saveManualIP() } }
                } header: {
                    Text("Pi-hole IP (optional)")
                } footer: {
                    Text("Leave it empty and the app discovers Pi-hole on the Wi-Fi network. If Pi-hole is not found, or stops responding, the device uses the network's default DNS.")
                }
            }
            .navigationTitle("Pi-hole DNS")
        }
    }
}
