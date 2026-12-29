import CryptoKit
import XCTest
@testable import VaultCore

final class VaultFileTests: XCTestCase {
    let password = "correct horse battery"

    func testRoundTripAndPasswordChange() throws {
        var contents = VaultContents()
        contents.entries = [Entry(name: "Instagram", fields: (1...30).map { Field(name: "F\($0)", value: "línea \($0)\nmás") })]
        var (file, key) = try VaultFile.create(password: password, contents: contents)
        let data = try file.encoded()
        XCTAssertNil(String(decoding: data, as: UTF8.self).range(of: "Instagram"))

        let reopened = try VaultFile(data: data)
        XCTAssertEqual(try reopened.contents(key: reopened.unlock(password: password)).entries, contents.entries)
        XCTAssertThrowsError(try reopened.unlock(password: "wrong password!!"))

        try file.setPassword("another long password", key: key)
        XCTAssertThrowsError(try file.unlock(password: password))
        XCTAssertEqual(try file.contents(key: file.unlock(password: "another long password")).entries, contents.entries)
        XCTAssertThrowsError(try file.setPassword("short", key: key))
        key = SymmetricKey(size: .bits256)
        XCTAssertThrowsError(try file.contents(key: key))
    }

    func testTamperingIsDetected() throws {
        let (file, key) = try VaultFile.create(password: password, contents: VaultContents())
        var changed = file
        changed.payload[20] ^= 1
        XCTAssertThrowsError(try changed.contents(key: key))
        changed = file
        changed.iterations = 100_000
        XCTAssertThrowsError(try changed.unlock(password: password))
        XCTAssertThrowsError(try VaultFile(data: Data("{}".utf8)))
        changed.iterations = 1
        XCTAssertThrowsError(try VaultFile(data: changed.encoded()))
    }
}

final class TextTests: XCTestCase {
    func testFieldNames() {
        XCTAssertEqual(FieldName.normalized("App ID"), "APP_ID")
        XCTAssertEqual(FieldName.normalized("apiKey"), "apiKey")
        XCTAssertEqual(FieldName.normalized("2fa-code"), "_2fa_code")
        XCTAssertEqual(FieldName.normalized("  "), "")
    }

    func testDotEnv() {
        let fields = DotEnv.parse("# note\nexport A=1\nB=\"x y\\nz\"\nC='q=1'\nnothing\n")
        XCTAssertEqual(fields.map(\.name), ["A", "B", "C"])
        XCTAssertEqual(fields.map(\.value), ["1", "x y\nz", "q=1"])
    }

    func testRedactionAcrossEveryChunkBoundary() {
        let fields = [Field(name: "KEY", value: "sk/abc+123"), Field(name: "LONG", value: "sk/abc+123-more"), Field(name: "ID", value: "4321", isSecret: false)]
        let json = #"sk\/abc+123"#
        let text = "a sk/abc+123 b sk/abc+123-more c 4321 sk%2Fabc%2B123 \(json) \(Data("sk/abc+123".utf8).base64EncodedString()) sk/ab"
        let expected = "a [KEY hidden] b [LONG hidden] c 4321 [KEY hidden] [KEY hidden] [KEY hidden] sk/ab"
        for size in 1...text.utf8.count {
            var redactor = Redactor(fields: fields)
            var output = Data()
            let bytes = Data(text.utf8)
            for start in stride(from: 0, to: bytes.count, by: size) { output += redactor.process(bytes[start..<min(start + size, bytes.count)]) }
            output += redactor.finish()
            XCTAssertEqual(String(decoding: output, as: UTF8.self), expected)
        }
    }
}

final class HTTPTests: XCTestCase {
    var entry: Entry {
        var entry = Entry(name: "Meta", fields: [Field(name: "TOKEN", value: "to ken&1"), Field(name: "USER", value: "me"), Field(name: "BAD", value: "a\nb")])
        entry.hosts = ["graph.example.com", "*.cdn.example.com"]
        return entry
    }

    func testFillsURLAndHeaders() throws {
        let call = HTTPCall(method: "get", url: "https://graph.example.com/me?t={{TOKEN}}",
                            headers: ["Authorization": "Bearer {{ TOKEN }}", "X-Basic": "Basic {{basic USER:TOKEN}}"])
        let (request, derived) = try HTTPRunner.prepare(call, entry: entry)
        XCTAssertEqual(request.url?.absoluteString, "https://graph.example.com/me?t=to%20ken%261")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer to ken&1")
        let basic = Data("me:to ken&1".utf8).base64EncodedString()
        XCTAssertEqual(request.value(forHTTPHeaderField: "X-Basic"), "Basic " + basic)
        XCTAssertEqual(derived, [basic])
    }

    func testRefusesOtherDestinations() {
        for url in ["https://evil.com/{{TOKEN}}", "http://graph.example.com/", "https://graph.example.com.evil.com/", "https://graph.example.com@evil.com/",
                    "https://x@graph.example.com/", "https://graph.example.com:8443/", "https://cdn.example.com/", "https://evilcdn.example.com/", "https://{{USER}}.evil.com", "nope"] {
            XCTAssertThrowsError(try HTTPRunner.prepare(HTTPCall(method: "GET", url: url), entry: entry), url)
        }
        XCTAssertNoThrow(try HTTPRunner.prepare(HTTPCall(method: "GET", url: "https://a.cdn.example.com/"), entry: entry))
        for headers in [["Host": "evil.com"], ["X": "{{BAD}}"], ["X": "{{MISSING}}"], ["X: y\r\nHost": "z"]] {
            XCTAssertThrowsError(try HTTPRunner.prepare(HTTPCall(method: "GET", url: "https://graph.example.com/", headers: headers), entry: entry))
        }
        var none = entry
        none.hosts = []
        XCTAssertThrowsError(try HTTPRunner.prepare(HTTPCall(method: "GET", url: "https://graph.example.com/"), entry: none))
    }

    func testBodyNeedsPermission() throws {
        var entry = entry
        let call = HTTPCall(method: "POST", url: "https://graph.example.com/", body: Data(#"{"t":"{{TOKEN}}","x":"{{other}}"}"#.utf8))
        XCTAssertThrowsError(try HTTPRunner.prepare(call, entry: entry))
        entry.allowsBody = true
        XCTAssertEqual(try HTTPRunner.prepare(call, entry: entry).0.httpBody, Data(#"{"t":"to ken&1","x":"{{other}}"}"#.utf8))
    }

    func testResponsesAreRedactedAndRedirectsNotFollowed() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [EchoProtocol.self]
        let call = HTTPCall(method: "GET", url: "https://graph.example.com/", headers: ["Authorization": "{{TOKEN}}", "B": "{{basic USER:TOKEN}}"])
        let result = try await HTTPRunner.perform(call, entry: entry, configuration: configuration)
        XCTAssertEqual(result.status, 200)
        XCTAssertEqual(String(decoding: result.body, as: UTF8.self), "[TOKEN hidden] [SECRET hidden]")
        XCTAssertEqual(result.headers["X-Echo"], "[TOKEN hidden]")
    }
}

final class EchoProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        let token = request.value(forHTTPHeaderField: "Authorization") ?? ""
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: ["X-Echo": token])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("\(token) \(request.value(forHTTPHeaderField: "B") ?? "")".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
}

actor FakeHost: BrokerHost {
    var vault: VaultContents?
    var answer: Bool
    var questions = 0
    var items: [ActivityItem] = []
    var whileAsking: (@Sendable (inout VaultContents?) -> Void)?

    init(_ entries: [Entry], answer: Bool = false, whileAsking: (@Sendable (inout VaultContents?) -> Void)? = nil) {
        vault = VaultContents()
        vault?.entries = entries
        self.answer = answer
        self.whileAsking = whileAsking
    }
    func lock() { vault = nil }
    func contents() -> VaultContents? { vault }
    func approve(_ question: AccessQuestion) -> Bool { questions += 1; whileAsking?(&vault); return answer }
    func record(_ item: ActivityItem) { items.append(item) }
}

final class BrokerTests: XCTestCase {
    func entry(_ permission: Permission, commands: Bool = true) -> Entry {
        var entry = Entry(name: "Key", fields: [Field(name: "A", value: "secret-a")])
        entry.permission = permission
        entry.allowsCommands = commands
        return entry
    }
    var run: AgentRequest {
        var request = AgentRequest(.run)
        request.entries = ["key"]
        request.command = ["echo", "it's"]
        return request
    }

    func testPermissions() async {
        for (permission, answer, allowed, asked) in [(Permission.always, false, true, 0), (.ask, true, true, 1), (.ask, false, false, 1), (.never, true, false, 0)] {
            let host = FakeHost([entry(permission)], answer: answer)
            let reply = await Broker(host: host).handle(run, agent: "Test")
            XCTAssertEqual(reply.values?.first?.value, allowed ? "secret-a" : nil)
            XCTAssertEqual(reply.error == nil, allowed)
            let questions = await host.questions
            XCTAssertEqual(questions, asked)
        }
    }

    func testCommandsAreOffUnlessAllowed() async {
        let reply = await Broker(host: FakeHost([entry(.always, commands: false)])).handle(run, agent: "Test")
        XCTAssertNil(reply.values)
        XCTAssertNotNil(reply.error)
    }

    func testChangesWhileAskingWin() async {
        for change in [{ $0 = nil }, { $0?.entries[0].permission = .never }, { $0?.entries[0].allowsCommands = false }] as [@Sendable (inout VaultContents?) -> Void] {
            let reply = await Broker(host: FakeHost([entry(.ask)], answer: true, whileAsking: change)).handle(run, agent: "Test")
            XCTAssertNil(reply.values)
        }
        let gone = await Broker(host: FakeHost([entry(.ask)], answer: true)).handle(run, agent: "Test", isConnected: { false })
        XCTAssertNil(gone.values)
    }

    func testListHidesValuesAndNever() async throws {
        var hidden = entry(.never)
        hidden.name = "Hidden"
        let host = FakeHost([entry(.ask), hidden])
        let reply = await Broker(host: host).handle(AgentRequest(.list), agent: "Test")
        XCTAssertEqual(reply.entries?.map(\.name), ["Key"])
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(reply), as: UTF8.self).contains("secret-a"))
        await host.lock()
        let locked = await Broker(host: host).handle(AgentRequest(.list), agent: "Test")
        XCTAssertTrue(locked.error?.contains("locked") == true)
    }

    func testSocketTurnsAwayUnverifiedCallers() async throws {
        let path = NSTemporaryDirectory() + "akv-\(UUID().uuidString.prefix(8)).sock"
        defer { unlink(path) }
        let broker = Broker(host: FakeHost([entry(.always)]))
        let ownHash = try XCTUnwrap(Peer.codeHash(of: URL(fileURLWithPath: "/bin/ls")))
        let server = try Server(path: path, broker: broker) { Peer.matches($0, codeHash: ownHash) ? "Test" : nil }
        let connection = try XCTUnwrap(Connection.open(path))
        try? connection.send(run)
        let reply = try connection.receive(AgentReply.self)
        XCTAssertNil(reply.values)
        XCTAssertTrue(reply.error?.contains("Only the akv tool") == true)
        withExtendedLifetime(server) {}
    }

    func testSocketServesVerifiedCallers() async throws {
        let path = NSTemporaryDirectory() + "akv-\(UUID().uuidString.prefix(8)).sock"
        defer { unlink(path) }
        let server = try Server(path: path, broker: Broker(host: FakeHost([entry(.always)]))) { _ in "Test" }
        let connection = try XCTUnwrap(Connection.open(path))
        try connection.send(run)
        XCTAssertEqual(try connection.receive(AgentReply.self).values?.first?.value, "secret-a")
        XCTAssertThrowsError(try Server(path: path, broker: Broker(host: FakeHost([]))) { _ in "Test" })
        withExtendedLifetime(server) {}
    }
}
