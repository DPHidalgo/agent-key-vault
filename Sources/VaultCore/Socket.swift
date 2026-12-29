import Darwin
import Foundation

public enum Paths {
    /// `AKV_HOME` moves everything, for tests.
    public static var overriddenHome: String? { ProcessInfo.processInfo.environment["AKV_HOME"] }
    public static var home: URL {
        if let overriddenHome { return URL(fileURLWithPath: overriddenHome, isDirectory: true) }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Agent Key Vault", isDirectory: true)
    }
    public static var socket: String { home.appendingPathComponent("agent.sock").path }
}

/// One request and one reply per connection, each a 4-byte length followed by JSON.
public final class Connection: @unchecked Sendable {
    static let largestMessage = 40 * 1024 * 1024
    public let descriptor: Int32

    init(descriptor: Int32) {
        self.descriptor = descriptor
        var on: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
    }
    deinit { close(descriptor) }

    public static func open(_ path: String = Paths.socket) -> Connection? {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { return nil }
        let connection = Connection(descriptor: descriptor)
        guard withAddress(path, { connect(descriptor, $0, $1) }) == 0 else { return nil }
        return connection
    }

    public func send<T: Encodable>(_ message: T) throws {
        let body = try JSONEncoder().encode(message)
        var length = UInt32(body.count).bigEndian
        let data = Data(bytes: &length, count: 4) + body
        try data.withUnsafeBytes { buffer in
            var sent = 0
            while sent < buffer.count {
                let count = write(descriptor, buffer.baseAddress! + sent, buffer.count - sent)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { throw VaultError("Lost the connection to Agent Key Vault.") }
                sent += count
            }
        }
    }

    public func receive<T: Decodable>(_ type: T.Type) throws -> T {
        let length = try readExactly(4).reduce(0) { $0 << 8 | Int($1) }
        guard length <= Self.largestMessage else { throw VaultError("The message is too large.") }
        return try JSONDecoder().decode(type, from: readExactly(length))
    }

    private func readExactly(_ count: Int) throws -> Data {
        var data = Data(count: count)
        try data.withUnsafeMutableBytes { buffer in
            var received = 0
            while received < count {
                let result = read(descriptor, buffer.baseAddress! + received, count - received)
                if result < 0, errno == EINTR { continue }
                guard result > 0 else { throw VaultError("Lost the connection to Agent Key Vault.") }
                received += result
            }
        }
        return data
    }

    var isOpen: Bool {
        var byte: UInt8 = 0
        let count = recv(descriptor, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
        return count > 0 || (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
    }

    static func withAddress(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32) -> Int32 {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else { return -1 }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
    }
}

public final class Server: @unchecked Sendable {
    private let queue = DispatchQueue(label: "akv.server", attributes: .concurrent)
    private let listener: Int32

    /// `verify` runs before anything is read. It returns the agent's name, or nil to turn the caller away.
    public init(path: String = Paths.socket, broker: Broker, verify: @escaping @Sendable (Int32) -> String?) throws {
        if Connection.open(path) != nil { throw VaultError("Agent Key Vault is already running.") }
        unlink(path)
        listener = socket(AF_UNIX, SOCK_STREAM, 0)
        _ = fcntl(listener, F_SETFD, FD_CLOEXEC)
        guard Connection.withAddress(path, { bind(listener, $0, $1) }) == 0, chmod(path, 0o600) == 0, listen(listener, 16) == 0 else {
            throw VaultError("Couldn't open the connection for agents at \(path).")
        }
        let listener = listener
        Thread.detachNewThread { [queue] in
            while true {
                let descriptor = accept(listener, nil, nil)
                if descriptor < 0 {
                    if errno == EINTR || errno == ECONNABORTED { continue }
                    if errno == EMFILE || errno == ENFILE { sleep(1); continue }
                    return
                }
                let connection = Connection(descriptor: descriptor)
                queue.async { Self.serve(connection, broker: broker, verify: verify) }
            }
        }
    }

    private static func serve(_ connection: Connection, broker: Broker, verify: (Int32) -> String?) {
        var timeout = timeval(tv_sec: 10, tv_usec: 0)
        for option in [SO_RCVTIMEO, SO_SNDTIMEO] {
            setsockopt(connection.descriptor, SOL_SOCKET, option, &timeout, socklen_t(MemoryLayout<timeval>.size))
        }
        guard let agent = verify(connection.descriptor) else {
            try? connection.send(AgentReply(error: "Only the akv tool inside the running Agent Key Vault app can connect. If the app was just updated, reopen it."))
            return
        }
        guard let request = try? connection.receive(AgentRequest.self) else { return }
        Task {
            let reply = await broker.handle(request, agent: agent, isConnected: { connection.isOpen })
            try? connection.send(reply)
        }
    }
}
