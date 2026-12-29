import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// Shared macOS, iPhone and iPad enrollment/discovery screen.
/// Embed in a signed application target with local network permission as needed.
public struct CommanderDirectoryView: View {
    @State private var server = ""
    @State private var invitation = ""
    @State private var target = ""
    @State private var credentials: DeviceCredentials?
    @State private var record: DeviceRecord?
    @State private var endpoint: DirectEndpoint?
    @Environment(\.openURL) private var openURL
    @Environment(\.scenePhase) private var phase
    @State private var remember: Bool
    @State private var busy = false
    @State private var status = "Enter your directory and invitation"
    private let store: AppleCredentialStore
    private let allowPersistence: Bool

    public init(store: AppleCredentialStore = AppleCredentialStore(), allowPersistence: Bool = true) {
        self.store = store
        self.allowPersistence = allowPersistence
        _remember = State(initialValue: allowPersistence)
    }

    public var body: some View {
        Form {
            Section("Directory") {
                TextField("HTTPS directory URL", text: $server)
                    .disabled(credentials != nil || busy)
                if let credentials {
                    Text("Enrolled as " + credentials.identity)
                    Button("Forget credentials / change server", role: .destructive) {
                        do {
                            if allowPersistence { try store.clear() }
                            self.credentials = nil; record = nil; endpoint = nil; invitation = ""
                            status = "Credentials removed"
                        } catch { status = "Unable to clear the saved credentials" }
                    }.disabled(busy)
                } else {
                    SecureField("One-time invitation", text: $invitation)
                    if allowPersistence { Toggle("Remember on this device", isOn: $remember) }
                    Button("Enroll this device") { enroll() }.disabled(busy)
                }
            }
            Section("Discover a device") {
                TextField("Remote device identity", text: $target).disabled(busy)
                Button("Discover") { discover() }.disabled(busy || credentials == nil)
                if let record {
                    Text(record.name)
                    Text(record.online ? "Online" : "Offline")
                    ForEach(record.addresses, id: \.self) { address in
                        Text(verbatim: address).textSelection(.enabled)
                    }
                    ForEach(NativeService.allCases.filter { record.services[$0.rawValue] != nil }, id: \.self) { service in
                        Button("Connect " + service.rawValue.uppercased()) { connect(service, record.identity) }
                            .disabled(busy || !record.online || credentials?.identity == record.identity)
                    }
                    if let endpoint {
                        Text(verbatim: endpoint.hostPort).textSelection(.enabled)
                        Button("Copy direct endpoint") { copyEndpoint(endpoint) }
                    }
                }
            }
            Section { Text(status) }
        }
        .navigationTitle("Connection Commander")
        .task {
            guard allowPersistence, credentials == nil else { return }
            do {
                if let saved = try store.load() {
                    credentials = saved; server = saved.origin.value
                    status = "Ready to discover a device"
                }
            } catch { status = "Saved credentials unavailable" }
        }
    }

    private func enroll() {
        let entered = server, code = invitation, persist = allowPersistence && remember
        busy = true
        Task { @MainActor in
            defer { busy = false }
            do {
                let origin = try DirectoryOrigin(entered)
                let issued = try await DirectoryClient(origin: origin).enroll(invitation: code)
                credentials = issued; server = issued.origin.value; invitation = ""
                if persist {
                    do { try store.save(issued) }
                    catch { status = "Enrolled for this session; credential storage failed"; return }
                }
                status = "Enrolled. Discover a remote device."
            } catch {
                status = "Enrollment failed. Check the directory and invitation."
            }
        }
    }

    private func discover() {
        guard let credentials else { return }
        let identity = target.trimmingCharacters(in: .whitespacesAndNewlines)
        record = nil; endpoint = nil; busy = true
        Task { @MainActor in
            defer { busy = false }
            do {
                record = try await DirectoryClient(origin: credentials.origin)
                    .lookup(identity: identity, credentials: credentials)
                status = "Directory lookup complete"
            } catch {
                status = "Discovery failed. Check the device identity and directory."
            }
        }
    }

    private func connect(_ service: NativeService, _ identity: String) {
        guard let credentials, identity != credentials.identity,
              target.trimmingCharacters(in:.whitespacesAndNewlines)==identity else {
            status="Discover the selected device again"; return
        }
        endpoint=nil; busy=true; status="Checking direct route…"
        Task { @MainActor in
            defer { busy=false }
            do {
                let current=try await DirectoryClient(origin:credentials.origin)
                    .lookup(identity:identity,credentials:credentials)
                record=current
                let direct=try await DirectRouteResolver.resolve(record:current,target:identity,service:service)
                guard self.credentials==credentials,
                      target.trimmingCharacters(in:.whitespacesAndNewlines)==identity else { return }
                endpoint=direct
                status="Direct TCP service reachable. The client handles authentication."
                guard phase == .active, let url=direct.url else { return }
                openURL(url) { accepted in
                    if !accepted {
                        Task { @MainActor in status="No matching native handler. Copy the direct endpoint." }
                    }
                }
            } catch {
                status="No reachable direct service. No relay attempted."
            }
        }
    }

    private func copyEndpoint(_ endpoint: DirectEndpoint) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(endpoint.hostPort,forType:.string)
        #else
        UIPasteboard.general.string=endpoint.hostPort
        #endif
        status="Direct endpoint copied. Use your chosen client's direct connection."
    }
}
