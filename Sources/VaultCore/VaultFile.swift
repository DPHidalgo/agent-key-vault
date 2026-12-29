import CommonCrypto
import CryptoKit
import Foundation

/// The encrypted vault as stored on disk.
///
/// A random 256-bit data key encrypts the contents with AES-GCM. The data key is itself encrypted
/// with a key derived from the master password (PBKDF2-SHA256).
public struct VaultFile: Codable, Sendable {
    public static let minimumPasswordLength = 12
    static let defaultIterations = 1_000_000

    var version = 1
    public private(set) var id = UUID()
    var iterations: Int
    var salt: Data
    var wrappedKey: Data
    var payload: Data

    public static func create(password: String, contents: VaultContents) throws -> (VaultFile, SymmetricKey) {
        let key = SymmetricKey(size: .bits256)
        var file = VaultFile(iterations: defaultIterations, salt: Data(), wrappedKey: Data(), payload: Data())
        try file.setPassword(password, key: key)
        try file.setContents(contents, key: key)
        return (file, key)
    }

    public init(data: Data) throws {
        guard let file = try? JSONDecoder().decode(VaultFile.self, from: data) else {
            throw VaultError("This isn't an Agent Key Vault file, or it's damaged.")
        }
        guard file.version == 1 else { throw VaultError("This vault was made by a newer version of the app.") }
        // The header isn't trusted until the password checks out, so bound the work it can ask for.
        guard (100_000...20_000_000).contains(file.iterations), file.salt.count >= 16 else {
            throw VaultError("This vault file is damaged.")
        }
        self = file
    }

    private init(iterations: Int, salt: Data, wrappedKey: Data, payload: Data) {
        self.iterations = iterations
        self.salt = salt
        self.wrappedKey = wrappedKey
        self.payload = payload
    }

    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(self)
    }

    public func unlock(password: String) throws -> SymmetricKey {
        let passwordKey = try Self.derive(password, salt: salt, iterations: iterations)
        guard let box = try? AES.GCM.SealedBox(combined: wrappedKey),
              let key = try? AES.GCM.open(box, using: passwordKey, authenticating: header)
        else { throw VaultError("That password doesn't open this vault.") }
        return SymmetricKey(data: key)
    }

    public func contents(key: SymmetricKey) throws -> VaultContents {
        try Self.open(payload, key: key, context: "contents:\(id)")
    }

    public mutating func setContents(_ contents: VaultContents, key: SymmetricKey) throws {
        payload = try Self.seal(contents, key: key, context: "contents:\(id)")
    }

    public mutating func setPassword(_ password: String, key: SymmetricKey) throws {
        guard password.count >= Self.minimumPasswordLength else {
            throw VaultError("Use at least \(Self.minimumPasswordLength) characters.")
        }
        iterations = Self.defaultIterations
        salt = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let passwordKey = try Self.derive(password, salt: salt, iterations: iterations)
        let raw = key.withUnsafeBytes { Data($0) }
        wrappedKey = try AES.GCM.seal(raw, using: passwordKey, authenticating: header).combined!
    }

    public static func seal<T: Encodable>(_ value: T, key: SymmetricKey, context: String) throws -> Data {
        try AES.GCM.seal(JSONEncoder().encode(value), using: key, authenticating: Data(context.utf8)).combined!
    }

    public static func open<T: Decodable>(_ data: Data, key: SymmetricKey, context: String) throws -> T {
        guard let box = try? AES.GCM.SealedBox(combined: data),
              let plain = try? AES.GCM.open(box, using: key, authenticating: Data(context.utf8))
        else { throw VaultError("This vault file is damaged or was changed by something else.") }
        return try JSONDecoder().decode(T.self, from: plain)
    }

    private var header: Data {
        Data("agent-key-vault:\(version):\(id):\(iterations):\(salt.base64EncodedString())".utf8)
    }

    private static func derive(_ password: String, salt: Data, iterations: Int) throws -> SymmetricKey {
        // Accented characters can be typed in two Unicode forms; use one.
        let password = Array(password.precomposedStringWithCanonicalMapping.utf8)
        var output = [UInt8](repeating: 0, count: 32)
        let status = salt.withUnsafeBytes { saltBytes in
            password.withUnsafeBytes { passwordBytes in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passwordBytes.bindMemory(to: CChar.self).baseAddress, password.count,
                    saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                    &output, output.count)
            }
        }
        guard status == kCCSuccess else { throw VaultError("Couldn't derive a key from the password.") }
        defer { for index in output.indices { output[index] = 0 } }
        return SymmetricKey(data: output)
    }
}
