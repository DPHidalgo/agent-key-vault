import SwiftUI
import VaultCore

struct SettingsView: View {
    var body: some View {
        TabView {
            GeneralSettings().tabItem { Label("General", systemImage: "gearshape") }
            AgentSettings().tabItem { Label("Agents", systemImage: "terminal") }
        }
        .frame(width: 520, height: 440)
    }
}

private struct GeneralSettings: View {
    @EnvironmentObject private var model: VaultModel
    @State private var current = ""
    @State private var new = ""
    @State private var repeated = ""
    @State private var passwordChanged = false

    var body: some View {
        if model.state != .unlocked {
            ContentUnavailableView("Unlock the vault to change settings", systemImage: "lock")
        } else {
            Form {
                Section("Starting") {
                    Toggle("Open at login", isOn: $model.opensAtLogin)
                    Toggle(isOn: Binding(get: { model.remembersKey }) { value in
                        Task { if await model.confirm("change how the vault opens") { model.remembersKey = value } }
                    }) {
                        Text("Unlock by itself on this Mac")
                        Text("Keeps the vault's key in your login Keychain, so anyone using your Mac account can open the vault.")
                    }
                }
                Section("Protection") {
                    Toggle(isOn: Binding(get: { model.contents.settings.confirmWithTouchID }) { value in
                        // Turning it off needs the same check it removes.
                        Task { if await VaultModel.authenticate("change this setting") { model.change { $0.settings.confirmWithTouchID = value } } }
                    }) {
                        Text("Confirm with Touch ID or your Mac password")
                        Text("Before approving a request, showing values or changing permissions.")
                    }
                }
                Section("Backup") {
                    Toggle(isOn: Binding(get: { model.contents.settings.backUpToICloud }) { value in
                        model.change { $0.settings.backUpToICloud = value }
                    }) {
                        Text("Copy the encrypted vault to iCloud Drive")
                        if !model.backupStatus.isEmpty { Text(model.backupStatus) }
                    }
                }
                Section("Master password") {
                    SecureField("Current", text: $current)
                    SecureField("New", text: $new)
                    SecureField("Repeat new", text: $repeated)
                    HStack {
                        Button("Change Password") {
                            Task {
                                passwordChanged = await model.changePassword(from: current, to: new)
                                if passwordChanged { (current, new, repeated) = ("", "", "") }
                            }
                        }
                        .disabled(model.isBusy || current.isEmpty || new.count < VaultFile.minimumPasswordLength || new != repeated)
                        Text(passwordChanged ? "Password changed." : "At least \(VaultFile.minimumPasswordLength) characters.").foregroundStyle(.secondary)
                    }
                }
            }.formStyle(.grouped)
        }
    }
}

private struct AgentSettings: View {
    @State private var message = ""
    private var tool: String { Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/akv").path }
    private var link: URL { FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/bin/akv") }

    var body: some View {
        Form {
            Section {
                command("Claude Code", "claude mcp add --scope user agent-key-vault -- '\(tool)' mcp")
                command("Codex", "codex mcp add agent-key-vault -- '\(tool)' mcp")
                command("Other", "'\(tool)' mcp")
            } header: { Text("Connect an agent") } footer: {
                Text("Run the command in a terminal, then start a new agent session.").foregroundStyle(.secondary)
            }
            Section("Command line") {
                LabeledContent {
                    Button("Install", action: install)
                } label: {
                    Text("akv")
                    Text(message.isEmpty ? "Adds a link at ~/.local/bin/akv" : message)
                }
            }
        }.formStyle(.grouped)
    }

    private func command(_ name: String, _ text: String) -> some View {
        LabeledContent {
            Button("Copy") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
            }
        } label: {
            Text(name)
            Text(text).font(.caption.monospaced()).textSelection(.enabled)
        }
    }

    private func install() {
        let files = FileManager.default
        do {
            try files.createDirectory(at: link.deletingLastPathComponent(), withIntermediateDirectories: true)
            if let existing = try? files.destinationOfSymbolicLink(atPath: link.path) {
                guard existing.hasSuffix("/Contents/MacOS/akv") else { throw VaultError("Something else is already at \(link.path).") }
                try files.removeItem(at: link)
            }
            try files.createSymbolicLink(atPath: link.path, withDestinationPath: tool)
            message = "Installed at ~/.local/bin/akv"
        } catch { message = error.localizedDescription }
    }
}
