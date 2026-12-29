import CommanderApple
import SwiftUI
#if os(macOS)
import AppKit
import Darwin

@main struct CommanderMac: App {
    init() {
        if CommandLine.arguments == ["--smoke-test"] ||
            CommandLine.arguments.dropFirst().elementsEqual(["--smoke-test"]) {
            // Verify linked executable entry and construction of the actual view.
            // No network request, credential read or UI interaction is performed.
            _ = CommanderDirectoryView(allowPersistence: false)
            print("PASS: native macOS lab executable entry and SwiftUI view construction")
            exit(0)
        }
    }

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                CommanderDirectoryView(allowPersistence: false)
                    .frame(minWidth: 480, minHeight: 520)
            }
        }
    }
}
#else
// The macOS-only executable is not an iOS host app.
@main struct CommanderMac {
    static func main() {}
}
#endif
