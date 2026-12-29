import SwiftUI
import VaultCore

@main
struct AgentKeyVaultApp: App {
    @NSApplicationDelegateAdaptor private var delegate: AppDelegate
    @StateObject private var model = AppDelegate.model

    var body: some Scene {
        Window("Agent Key Vault", id: "main") {
            RootView()
                .environmentObject(model)
                .frame(minWidth: 640, minHeight: 420)
                .alert("Agent Key Vault", isPresented: .init(get: { model.problem != nil }, set: { if !$0 { model.problem = nil } })) {
                    Button("OK") {}
                } message: { Text(model.problem ?? "") }
        }
        .defaultSize(width: 760, height: 520)
        .commands {
            CommandGroup(after: .appInfo) {
                Button("Lock Vault") { model.lock() }.keyboardShortcut("l").disabled(model.state != .unlocked)
            }
        }
        Settings { SettingsView().environmentObject(model) }
        MenuBarExtra {
            MenuBarItems().environmentObject(model)
        } label: {
            Image(systemName: model.state == .unlocked ? "key.fill" : "lock.fill")
                .accessibilityLabel(model.state == .unlocked ? "Agent Key Vault, unlocked" : "Agent Key Vault, locked")
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    @MainActor static let model = VaultModel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        var none = rlimit(rlim_cur: 0, rlim_max: 0)
        setrlimit(RLIMIT_CORE, &none)  // A crash must not write the keys to disk.
        Self.model.start()
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

struct MenuBarItems: View {
    @EnvironmentObject private var model: VaultModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Open Agent Key Vault") {
            openWindow(id: "main")
            NSApp.activate()
        }
        Button("Lock Vault") { model.lock() }.disabled(model.state != .unlocked)
        Divider()
        Button("Quit") { NSApp.terminate(nil) }
    }
}

struct RootView: View {
    @EnvironmentObject private var model: VaultModel

    var body: some View {
        switch model.state {
        case .new: WelcomeView()
        case .locked: UnlockView()
        case .unlocked: EntriesView()
        }
    }
}
