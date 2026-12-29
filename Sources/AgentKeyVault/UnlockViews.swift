import SwiftUI
import UniformTypeIdentifiers
import VaultCore

struct UnlockView: View {
    @EnvironmentObject private var model: VaultModel
    @State private var password = ""
    @FocusState private var isFocused: Bool

    var body: some View {
        VStack(spacing: 16) {
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 80, height: 80).accessibilityHidden(true)
            Text("Vault locked").font(.title2.bold())
            SecureField("Master password", text: $password).frame(width: 260).focused($isFocused).onSubmit(unlock)
            Button("Unlock", action: unlock).keyboardShortcut(.defaultAction).disabled(password.isEmpty || model.isBusy)
            Text("It stays unlocked until you lock it, quit the app or restart.").font(.callout).foregroundStyle(.secondary)
        }
        .textFieldStyle(.roundedBorder)
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear { isFocused = true }
    }

    private func unlock() {
        guard !password.isEmpty, !model.isBusy else { return }
        Task {
            await model.unlock(password: password)
            password = ""
        }
    }
}

struct WelcomeView: View {
    @EnvironmentObject private var model: VaultModel
    @State private var password = ""
    @State private var repeated = ""
    @State private var backup: URL?
    @State private var isChoosingBackup = false

    private var isReady: Bool {
        !model.isBusy && (backup != nil ? !password.isEmpty : password.count >= VaultFile.minimumPasswordLength && password == repeated)
    }

    var body: some View {
        VStack(spacing: 16) {
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 80, height: 80).accessibilityHidden(true)
            if let backup {
                Text("Restore a backup").font(.title2.bold())
                Text(backup.lastPathComponent).foregroundStyle(.secondary)
                SecureField("Master password of the backup", text: $password).frame(width: 260).onSubmit(go)
                Button("Restore", action: go).keyboardShortcut(.defaultAction).disabled(!isReady)
                Button("Create a new vault instead") { self.backup = nil }.buttonStyle(.link)
            } else {
                Text("Create your vault").font(.title2.bold())
                VStack(alignment: .leading, spacing: 8) {
                    SecureField("Master password", text: $password)
                    SecureField("Repeat password", text: $repeated).onSubmit(go)
                    Text(!repeated.isEmpty && password != repeated ? "The passwords don't match." : "At least \(VaultFile.minimumPasswordLength) characters. Nobody can recover it if you forget it, so keep a copy somewhere safe.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                .frame(width: 300)
                Button("Create Vault", action: go).keyboardShortcut(.defaultAction).disabled(!isReady)
                Button("Restore a backup…") { isChoosingBackup = true }.buttonStyle(.link)
            }
        }
        .textFieldStyle(.roundedBorder)
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .fileImporter(isPresented: $isChoosingBackup, allowedContentTypes: [UTType(filenameExtension: "akv") ?? .data]) { result in
            backup = try? result.get()
            password = ""
        }
    }

    private func go() {
        guard isReady else { return }
        Task {
            if let backup { await model.restore(from: backup, password: password) } else { await model.create(password: password) }
        }
    }
}
