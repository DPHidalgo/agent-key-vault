import Foundation

public struct AgentRequest: Codable, Sendable {
    public enum Operation: String, Codable, Sendable { case list, run, http }
    public var operation: Operation
    public var entries: [String] = []
    public var command: [String] = []
    public var directory: String?
    public var http: HTTPCall?

    public init(_ operation: Operation) { self.operation = operation }
}

public struct EntrySummary: Codable, Sendable {
    public var name: String
    public var notes: String
    public var fields: [String]
    public var permission: Permission
    public var hosts: [String]
    public var allowsCommands: Bool
}

public struct AgentReply: Codable, Sendable {
    public var error: String?
    public var entries: [EntrySummary]?
    public var values: [Field]?
    public var http: HTTPResult?

    public init(error: String? = nil) { self.error = error }
}

/// What a person is asked to approve.
public struct AccessQuestion: Sendable {
    public var entry: Entry
    public var agent: String
    public var action: String
    public var directory: String?

    public init(entry: Entry, agent: String, action: String, directory: String?) {
        self.entry = entry
        self.agent = agent
        self.action = action
        self.directory = directory
    }
}

public protocol BrokerHost: AnyObject, Sendable {
    /// Nil while the vault is locked.
    func contents() async -> VaultContents?
    func approve(_ question: AccessQuestion) async -> Bool
    func record(_ item: ActivityItem) async
}

/// Decides every agent request. The host only stores data and asks the person.
public struct Broker: Sendable {
    let host: BrokerHost
    let send: @Sendable (HTTPCall, Entry) async throws -> HTTPResult

    public init(host: BrokerHost, send: @escaping @Sendable (HTTPCall, Entry) async throws -> HTTPResult = { try await HTTPRunner.perform($0, entry: $1) }) {
        self.host = host
        self.send = send
    }

    public func handle(_ request: AgentRequest, agent: String, isConnected: @Sendable () -> Bool = { true }) async -> AgentReply {
        do { return try await answer(request, agent: agent, isConnected: isConnected) } catch {
            return AgentReply(error: error.localizedDescription)
        }
    }

    private func answer(_ request: AgentRequest, agent: String, isConnected: () -> Bool) async throws -> AgentReply {
        var reply = AgentReply()
        switch request.operation {
        case .list:
            reply.entries = try await unlocked().entries.filter { $0.permission != .never }.map {
                EntrySummary(name: $0.name, notes: $0.notes, fields: $0.fields.map(\.name), permission: $0.permission,
                             hosts: $0.hosts, allowsCommands: $0.allowsCommands)
            }
        case .run:
            guard !request.command.isEmpty, !request.entries.isEmpty else { throw VaultError("Name an entry and a command.") }
            let action = "Run: " + request.command.map(Self.quoted).joined(separator: " ")
            var values: [Field] = []
            for name in request.entries {
                let entry = try await authorize(name, agent: agent, action: action, directory: request.directory, isConnected: isConnected) {
                    guard $0.allowsCommands else {
                        throw VaultError("“\($0.name)” can't be used in commands. Use `akv http`, or ask the user to allow commands.")
                    }
                }
                for field in entry.fields {
                    guard !values.contains(where: { $0.name == field.name }) else {
                        throw VaultError("Two entries both have a field named \(field.name).")
                    }
                    values.append(field)
                }
            }
            reply.values = values
        case .http:
            guard let call = request.http, let name = request.entries.first, request.entries.count == 1 else {
                throw VaultError("Name one entry and a request.")
            }
            var action = "\(call.method.uppercased()) \(call.url)"
            for (header, value) in call.headers.sorted(by: { $0.key < $1.key }) { action += "\n\(header): \(value)" }
            if let body = call.body {
                action += "\n\n" + (String(data: body.prefix(2000), encoding: .utf8) ?? "(\(body.count) bytes)")
                if body.count > 2000 { action += "\n… (\(body.count) bytes in total)" }
            }
            let entry = try await authorize(name, agent: agent, action: action, directory: nil, isConnected: isConnected) {
                _ = try HTTPRunner.prepare(call, entry: $0)
            }
            reply.http = try await send(call, entry)
        }
        return reply
    }

    private func unlocked() async throws -> VaultContents {
        guard let contents = await host.contents() else {
            throw VaultError("Agent Key Vault is locked. Ask the user to unlock it, then try again.")
        }
        return contents
    }

    private func authorize(_ name: String, agent: String, action: String, directory: String?, isConnected: () -> Bool,
                           check: (Entry) throws -> Void) async throws -> Entry {
        func current() async throws -> Entry {
            guard let entry = try await unlocked().entry(named: name), entry.permission != .never else {
                throw VaultError("There's no entry named “\(name)” that agents can use. Run `akv list`.")
            }
            try check(entry)
            return entry
        }
        let entry = try await current()
        let allowed: Bool
        if entry.permission == .always {
            allowed = true
        } else {
            allowed = await host.approve(AccessQuestion(entry: entry, agent: agent, action: action, directory: directory))
        }
        let outcome = allowed ? "Allowed" : "Refused"
        await host.record(ActivityItem(agent: agent, entry: entry.name, action: String(action.prefix(500)), outcome: outcome))
        guard allowed else { throw VaultError("The user didn't approve using “\(entry.name)”.") }
        guard isConnected() else { throw VaultError("The agent stopped waiting.") }
        // The vault may have been locked or changed while the person was deciding.
        let latest = try await current()
        guard latest.id == entry.id else { throw VaultError("“\(name)” changed while waiting. Try again.") }
        return latest
    }

    static func quoted(_ argument: String) -> String {
        argument.range(of: #"^[A-Za-z0-9_./:=@%+,-]+$"#, options: .regularExpression) != nil
            ? argument : "'" + argument.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
