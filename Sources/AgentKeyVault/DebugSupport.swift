#if DEBUG
import SwiftUI
import VaultCore

/// Lets scripts/test-app.sh use a throwaway vault without a person. Not compiled into release builds.
@MainActor
enum DebugSupport {
    private static let environment = ProcessInfo.processInfo.environment
    static var hidesApprovals: Bool { environment["AKV_TEST_HIDE_APPROVALS"] != nil }

    static func prepare(_ model: VaultModel) {
        guard Paths.overriddenHome != nil, let password = environment["AKV_TEST_PASSWORD"] else { return }
        Task {
            if let folder = environment["AKV_TEST_SCREENSHOTS"] { snapshot(WelcomeView(), 760, 520, "welcome", model, folder) }
            await model.create(password: password)
            var web = Entry(name: "Echo", fields: [Field(name: "API_KEY", value: "sk-test-1234567890"), Field(name: "ACCOUNT_ID", value: "acct_42", isSecret: false)])
            web.permission = .always
            web.hosts = ["postman-echo.com"]
            web.allowsCommands = true
            web.notes = "Test entry"
            var ask = web, never = web
            (ask.id, ask.name, ask.permission) = (UUID(), "Instagram", .ask)
            (never.id, never.name, never.permission) = (UUID(), "Bank", .never)
            for entry in [web, ask, never] { _ = model.save(entry) }
            if environment["AKV_TEST_REMEMBER"] != nil { model.remembersKey = true }
            if let folder = environment["AKV_TEST_SCREENSHOTS"] { screenshots(model, folder, ask) }
        }
    }

    private static func screenshots(_ model: VaultModel, _ folder: String, _ entry: Entry) {
        snapshot(EntriesView(), 760, 520, "entries", model, folder)
        snapshot(EntryDetail(entry: entry, edit: {}), 540, 520, "detail", model, folder)
        snapshot(EntryEditor(entry: entry, onSave: { _ in }), 640, 520, "editor", model, folder)
        snapshot(SettingsView(), 520, 440, "settings", model, folder)
        snapshot(UnlockView(), 760, 520, "locked", model, folder)
        Task {
            let question = AccessQuestion(entry: entry, agent: "Claude Code", action: "POST https://graph.example.com/v1/media\nAuthorization: Bearer {{API_KEY}}", directory: "/Users/me/project")
            Task { _ = await model.approve(question) }
            try? await Task.sleep(for: .milliseconds(500))
            snapshot(ApprovalView(), 440, 270, "approval", model, folder)
        }
    }

    private static func snapshot(_ view: some View, _ width: CGFloat, _ height: CGFloat, _ name: String, _ model: VaultModel, _ folder: String) {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: width, height: height), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentViewController = NSHostingController(rootView: view.environmentObject(model).frame(width: width, height: height).background(Color(nsColor: .windowBackgroundColor)))
        Task {
            try? await Task.sleep(for: .seconds(1))
            guard let content = window.contentView, let bitmap = content.bitmapImageRepForCachingDisplay(in: content.bounds) else { return }
            content.cacheDisplay(in: content.bounds, to: bitmap)
            try? bitmap.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: folder).appendingPathComponent(name + ".png"))
        }
    }
}
#endif
