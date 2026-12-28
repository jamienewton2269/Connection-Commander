import SwiftUI

/// Shared macOS, iPhone and iPad enrollment/discovery screen.
/// Embed in a signed application target; native viewer launch is a separate layer.
public struct CommanderDirectoryView: View {
    @State private var server = ""
    @State private var invitation = ""
    @State private var target = ""
    @State private var credentials: DeviceCredentials?
    @State private var record: DeviceRecord?
    @State private var remember = true
    @State private var busy = false
    @State private var status = "Enter your directory and invitation"
    private let store: AppleCredentialStore

    public init(store: AppleCredentialStore = AppleCredentialStore()) { self.store = store }

    public var body: some View {
        Form {
            Section("Directory") {
                TextField("HTTPS directory URL", text: $server)
                    .disabled(credentials != nil || busy)
                if let credentials {
                    Text("Enrolled as " + credentials.identity)
                    Button("Forget credentials / change server", role: .destructive) {
                        do {
                            try store.clear()
                            self.credentials = nil; record = nil; invitation = ""
                            status = "Credentials removed"
                        } catch { status = "Unable to clear the saved credentials" }
                    }.disabled(busy)
                } else {
                    SecureField("One-time invitation", text: $invitation)
                    Toggle("Remember on this device", isOn: $remember)
                    Button("Enroll this device") { enroll() }.disabled(busy)
                }
            }
            Section("Discover a device") {
                TextField("Remote device identity", text: $target)
                Button("Discover") { discover() }.disabled(busy || credentials == nil)
                if let record {
                    Text(record.name)
                    Text(record.online ? "Online" : "Offline")
                    ForEach(record.addresses, id: \.self) { address in
                        Text(verbatim: address).textSelection(.enabled)
                    }
                    ForEach(record.services.keys.sorted(), id: \.self) { key in
                        Text(verbatim: key.uppercased() + " " + String(record.services[key] ?? 0))
                    }
                }
            }
            Section { Text(status) }
        }
        .navigationTitle("Connection Commander")
        .task {
            guard credentials == nil else { return }
            do {
                if let saved = try store.load() {
                    credentials = saved; server = saved.origin.value
                    status = "Ready to discover a device"
                }
            } catch { status = "Saved credentials unavailable" }
        }
    }

    private func enroll() {
        let entered = server, code = invitation, persist = remember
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
        record = nil; busy = true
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
}
