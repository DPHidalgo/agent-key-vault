import AppKit
import CryptoKit
import LocalAuthentication
import ServiceManagement
import VaultCore

struct PendingApproval: Identifiable {
    enum Answer { case deny, once, hour, always }
    let id = UUID()
    let question: AccessQuestion
    let finish: (Answer) -> Void
}

/// The unlocked vault. Everything here lives in memory until the vault is locked or the app quits.
@MainActor
final class VaultModel: ObservableObject {
    enum State { case new, locked, unlocked }

    @Published private(set) var state = State.locked
    @Published private(set) var contents = VaultContents()
    @Published private(set) var activity: [ActivityItem] = []
    @Published private(set) var approvals: [PendingApproval] = []
    @Published private(set) var backupStatus = ""
    @Published private(set) var isBusy = false
    @Published var problem: String?

    private var file: VaultFile?
    private var key: SymmetricKey?
    private var hourGrants: [Entry.ID: Date] = [:]
    private var server: Server?
    private var approvalPanel: ApprovalPanel?
    private let backupQueue = DispatchQueue(label: "akv.backup")

    private var vaultURL: URL { Paths.home.appendingPathComponent("vault.akv") }
    private var activityURL: URL { Paths.home.appendingPathComponent("activity.akv") }

    // MARK: Starting

    func start() {
        do {
            try FileManager.default.createDirectory(at: Paths.home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let tool = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/akv")
            guard let hash = Peer.codeHash(of: tool) else { throw VaultError("The akv tool is missing from the app or isn't signed.") }
            server = try Server(broker: Broker(host: self)) { Peer.matches($0, codeHash: hash) ? Peer.agentName($0) : nil }
            if FileManager.default.fileExists(atPath: vaultURL.path) {
                file = try VaultFile(data: Data(contentsOf: vaultURL))
                if let key = RememberedKey.load(for: file!.id) { try? open(with: key) }
            } else {
                state = .new
            }
        } catch {
            problem = error.localizedDescription
        }
        #if DEBUG
        DebugSupport.prepare(self)
        #endif
    }

    // MARK: Unlocking

    func create(password: String) async {
        await busy {
            let (file, key) = try await Task.detached { try VaultFile.create(password: password, contents: VaultContents()) }.value
            try self.write(file)
            try self.open(with: key)
            self.backUp()
        }
    }

    func unlock(password: String) async {
        guard let file else { return }
        await busy { try self.open(with: try await Task.detached { try file.unlock(password: password) }.value) }
    }

    /// Checks the password before putting the backup in place.
    func restore(from url: URL, password: String) async {
        await busy {
            guard !FileManager.default.fileExists(atPath: self.vaultURL.path) else { throw VaultError("This Mac already has a vault.") }
            let file = try VaultFile(data: Data(contentsOf: url))
            let key = try await Task.detached { try file.unlock(password: password) }.value
            _ = try file.contents(key: key)
            try self.write(file)
            try self.open(with: key)
        }
    }

    func lock() {
        guard state == .unlocked else { return }
        approvals.forEach { $0.finish(.deny) }
        key = nil
        hourGrants = [:]
        contents = VaultContents()
        activity = []
        state = .locked
    }

    private func open(with key: SymmetricKey) throws {
        guard let file else { return }
        contents = try file.contents(key: key)
        self.key = key
        activity = (try? VaultFile.open(Data(contentsOf: activityURL), key: key, context: "activity")) ?? []
        state = .unlocked
    }

    private func busy(_ work: () async throws -> Void) async {
        isBusy = true
        defer { isBusy = false }
        do { try await work() } catch { problem = error.localizedDescription }
    }

    // MARK: Changing

    /// Saves first, so what's on screen is always what's on disk.
    @discardableResult
    func change(_ edit: (inout VaultContents) -> Void) -> Bool {
        guard let key, var file else { return false }
        var new = contents
        edit(&new)
        new.entries.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        do {
            try file.setContents(new, key: key)
            try write(file)
            contents = new
            backUp()
            return true
        } catch {
            problem = "Couldn't save: \(error.localizedDescription)"
            return false
        }
    }

    func save(_ entry: Entry) -> Bool {
        change { contents in
            contents.entries.removeAll { $0.id == entry.id }
            contents.entries.append(entry)
        }
    }

    func update(_ id: Entry.ID, _ edit: (inout Entry) -> Void) {
        hourGrants[id] = nil
        change { contents in
            if let index = contents.entries.firstIndex(where: { $0.id == id }) { edit(&contents.entries[index]) }
        }
    }

    func delete(_ id: Entry.ID) { change { $0.entries.removeAll { $0.id == id } } }

    func changePassword(from current: String, to new: String) async -> Bool {
        guard var file, let key else { return false }
        var changed = false
        await busy {
            file = try await Task.detached { [file] in
                _ = try file.unlock(password: current)
                var file = file
                try file.setPassword(new, key: key)
                return file
            }.value
            // An entry may have been saved in the meantime.
            try file.setContents(self.contents, key: key)
            try self.write(file)
            self.backUp()
            changed = true
        }
        return changed
    }

    private func write(_ file: VaultFile) throws {
        try Self.writePrivately(file.encoded(), to: vaultURL)
        self.file = file
    }

    nonisolated private static func writePrivately(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    // MARK: Backup

    /// Copies the encrypted file as it is. Each Mac and vault has its own copy, so they never overwrite each other.
    func backUp() {
        guard contents.settings.backUpToICloud, let file, let data = try? file.encoded() else { backupStatus = ""; return }
        let computer = (Host.current().localizedName ?? "Mac").replacingOccurrences(of: "/", with: "-").replacingOccurrences(of: ":", with: "-")
        let name = "\(computer) \(file.id.uuidString.prefix(8)).akv"
        let drive = Paths.overriddenHome.map { URL(fileURLWithPath: $0).appendingPathComponent("iCloud") }
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Mobile Documents/com~apple~CloudDocs")
        backupQueue.async {
            var status: String
            do {
                guard FileManager.default.fileExists(atPath: drive.path) else { throw VaultError("iCloud Drive is off on this Mac.") }
                let folder = drive.appendingPathComponent("Agent Key Vault")
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
                try Self.writePrivately(data, to: folder.appendingPathComponent(name))
                status = "Last copied \(Date().formatted(date: .abbreviated, time: .shortened))."
            } catch { status = "Not backed up: \(error.localizedDescription)" }
            Task { @MainActor [status] in self.backupStatus = status }
        }
    }

    // MARK: Confirming it's you

    func confirm(_ reason: String) async -> Bool {
        guard contents.settings.confirmWithTouchID else { return true }
        return await Self.authenticate(reason)
    }

    static func authenticate(_ reason: String) async -> Bool {
        (try? await LAContext().evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) ?? false
    }

    // MARK: Opening by itself

    var opensAtLogin: Bool {
        get { SMAppService.mainApp.status == .enabled }
        set {
            objectWillChange.send()
            do { newValue ? try SMAppService.mainApp.register() : try SMAppService.mainApp.unregister() } catch { problem = error.localizedDescription }
        }
    }

    var remembersKey: Bool {
        get { file.map { RememberedKey.exists(for: $0.id) } ?? false }
        set {
            guard let file, let key else { return }
            objectWillChange.send()
            if newValue {
                if !RememberedKey.save(key, for: file.id) { problem = "Couldn't save to the Keychain." }
            } else {
                RememberedKey.delete(for: file.id)
            }
        }
    }

    // MARK: Approvals

    private func ask(_ question: AccessQuestion) async -> Bool {
        if let until = hourGrants[question.entry.id], until > Date() { return true }
        let answer: PendingApproval.Answer = await withCheckedContinuation { continuation in
            var isFinished = false
            var approval: PendingApproval?
            approval = PendingApproval(question: question) { [weak self] answer in
                guard !isFinished else { return }
                isFinished = true
                self?.approvals.removeAll { $0.id == approval?.id }
                self?.showApprovals()
                continuation.resume(returning: answer)
            }
            approvals.append(approval!)
            showApprovals()
            // Agents stop waiting after about a minute, so a later yes would go nowhere.
            Task { [approval] in
                try? await Task.sleep(for: .seconds(50))
                approval?.finish(.deny)
            }
        }
        switch answer {
        case .deny: return false
        case .once: return true
        case .hour:
            hourGrants[question.entry.id] = Date().addingTimeInterval(3600)
            return true
        case .always:
            update(question.entry.id) { $0.permission = .always }
            return true
        }
    }

    private func showApprovals() {
        if approvals.isEmpty {
            approvalPanel?.orderOut(nil)
            approvalPanel = nil
        } else if approvalPanel == nil {
            #if DEBUG
            if DebugSupport.hidesApprovals { return }
            #endif
            approvalPanel = ApprovalPanel(model: self)
            approvalPanel?.orderFrontRegardless()
        }
    }
}

extension VaultModel: BrokerHost {
    nonisolated func contents() async -> VaultContents? { await MainActor.run { state == .unlocked ? contents : nil } }
    nonisolated func approve(_ question: AccessQuestion) async -> Bool { await ask(question) }

    nonisolated func record(_ item: ActivityItem) async {
        await MainActor.run {
            guard let key else { return }
            activity = Array(([item] + activity).prefix(200))
            if let data = try? VaultFile.seal(activity, key: key, context: "activity") { try? Self.writePrivately(data, to: activityURL) }
        }
    }
}

/// Keeps the vault's data key in the login Keychain. macOS lets only this app read the item without asking the user.
enum RememberedKey {
    private static func query(_ id: UUID) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: "com.dphidalgo.AgentKeyVault", kSecAttrAccount: id.uuidString]
    }

    static func exists(for id: UUID) -> Bool { SecItemCopyMatching(query(id) as CFDictionary, nil) == errSecSuccess }

    static func load(for id: UUID) -> SymmetricKey? {
        var result: CFTypeRef?
        let query = query(id).merging([kSecReturnData: true]) { $1 }
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data else { return nil }
        return SymmetricKey(data: data)
    }

    static func save(_ key: SymmetricKey, for id: UUID) -> Bool {
        delete(for: id)
        let item = query(id).merging([
            kSecValueData: key.withUnsafeBytes { Data($0) }, kSecAttrLabel: "Agent Key Vault",
        ]) { $1 }
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }

    static func delete(for id: UUID) { SecItemDelete(query(id) as CFDictionary) }
}
