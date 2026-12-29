import Foundation

public struct Field: Codable, Identifiable, Hashable, Sendable {
    public var id = UUID()
    public var name: String
    public var value: String
    /// Secret values are masked in the app and removed from what agents read back.
    public var isSecret: Bool

    public init(name: String, value: String, isSecret: Bool = true) {
        self.name = name
        self.value = value
        self.isSecret = isSecret
    }
}

public enum Permission: String, Codable, CaseIterable, Sendable {
    case ask, always, never
}

public struct Entry: Codable, Identifiable, Hashable, Sendable {
    public var id = UUID()
    public var name: String
    public var notes = ""
    public var fields: [Field]
    public var permission: Permission = .ask
    /// Hosts that web requests may send this entry's values to, e.g. `api.example.com` or `*.example.com`.
    public var hosts: [String] = []
    /// Lets `akv run` put the values in a command's environment, where the command can read them.
    public var allowsCommands = false
    /// Lets web requests carry values in the body, not only in the URL and headers.
    public var allowsBody = false

    public init(name: String, fields: [Field]) {
        self.name = name
        self.fields = fields
    }
}

/// Settings that weaken or strengthen protection live inside the encrypted vault, so no other program can edit them.
public struct VaultSettings: Codable, Hashable, Sendable {
    public var confirmWithTouchID = false
    public var backUpToICloud = true
    public init() {}
}

public struct VaultContents: Codable, Sendable {
    public var entries: [Entry] = []
    public var settings = VaultSettings()
    public init() {}

    public func entry(named name: String) -> Entry? {
        entries.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }
    }
}

public struct ActivityItem: Codable, Identifiable, Sendable {
    public var id = UUID()
    public var date = Date()
    public var agent: String
    public var entry: String
    public var action: String
    public var outcome: String

    public init(agent: String, entry: String, action: String, outcome: String) {
        self.agent = agent
        self.entry = entry
        self.action = action
        self.outcome = outcome
    }
}

public struct VaultError: LocalizedError, Equatable, Sendable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

public enum FieldName {
    /// Turns what a person types ("App ID") into a name that works as an environment variable ("APP_ID").
    public static func normalized(_ text: String) -> String {
        var name = ""
        for character in text.trimmingCharacters(in: .whitespacesAndNewlines) {
            if character.isASCII, character.isLetter || character.isNumber || character == "_" {
                name.append(character)
            } else if !name.hasSuffix("_") {
                name.append("_")
            }
        }
        if let first = name.first, first.isNumber { name = "_" + name }
        return name.contains(where: \.isLowercase) && text.contains(" ") ? name.uppercased() : name
    }
}

public enum DotEnv {
    public static func parse(_ text: String) -> [Field] {
        text.split(whereSeparator: \.isNewline).compactMap { rawLine in
            var line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("export ") { line = String(line.dropFirst(7)) }
            guard !line.hasPrefix("#"), let equals = line.firstIndex(of: "=") else { return nil }
            let name = FieldName.normalized(String(line[..<equals]))
            var value = line[line.index(after: equals)...].trimmingCharacters(in: .whitespaces)
            if value.count >= 2, let quote = value.first, quote == "\"" || quote == "'", value.last == quote {
                value = String(value.dropFirst().dropLast())
                if quote == "\"" { value = value.replacingOccurrences(of: "\\n", with: "\n") }
            }
            return name.isEmpty ? nil : Field(name: name, value: value)
        }
    }
}
