import Foundation
import VaultCore

let usage = """
akv: use keys from Agent Key Vault without seeing them.

  akv list
      Entries you can use, with their field names. Never shows values.

  akv http ENTRY METHOD URL [-H 'Name: value']... [-d DATA | -d @FILE | -d @-] [-i]
      Makes a web request from the app. Write {{FIELD}} where a value goes, in the URL or a header.
      Basic auth: -H 'Authorization: Basic {{basic USER_FIELD:PASSWORD_FIELD}}'
      -i also prints the status and headers. Exits with 22 for a 4xx or 5xx answer.

  akv run -e ENTRY [-e ENTRY]... [--file FIELD]... -- COMMAND [ARGS]...
      Runs a command with each field as an environment variable. Values are hidden in its output.
      --file writes a field to a temporary file and sets the variable to its path.

  akv mcp
      Runs an MCP server on standard input and output.

Prefer `akv http`: the value never leaves the app. Don't use `akv run` to print or copy values.
"""

func fail(_ message: String, code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("akv: \(message)\n".utf8))
    exit(code)
}

func ask(_ request: AgentRequest) throws -> AgentReply {
    var connection = Connection.open()
    if connection == nil, Paths.overriddenHome == nil, let app = appBundle() {
        let opener = Process()
        opener.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        opener.arguments = ["-g", app.path]
        opener.standardError = FileHandle.nullDevice
        try? opener.run()
        for _ in 0..<50 where connection == nil {
            usleep(100_000)
            connection = Connection.open()
        }
    }
    guard let connection else { throw VaultError("Agent Key Vault isn't running. Ask the user to open it.") }
    try? connection.send(request)  // If the app turned us away, its reply says why.
    let reply = try connection.receive(AgentReply.self)
    if let error = reply.error { throw VaultError(error) }
    return reply
}

func appBundle() -> URL? {
    var size: UInt32 = 4096
    var buffer = [CChar](repeating: 0, count: Int(size))
    guard _NSGetExecutablePath(&buffer, &size) == 0 else { return nil }
    let app = URL(fileURLWithPath: String(cString: buffer)).resolvingSymlinksInPath()
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    return app.pathExtension == "app" ? app : nil
}

func describe(_ entries: [EntrySummary]) -> String {
    if entries.isEmpty { return "No entries are available to agents.\n" }
    return entries.map { entry in
        var lines = [entry.name, "  fields: " + entry.fields.joined(separator: ", ")]
        lines.append("  http: " + (entry.hosts.isEmpty ? "no" : entry.hosts.joined(separator: ", ")))
        lines.append("  run: " + (entry.allowsCommands ? "yes" : "no"))
        if entry.permission == .ask { lines.append("  asks the user each time") }
        if !entry.notes.isEmpty { lines.append("  notes: " + entry.notes.replacingOccurrences(of: "\n", with: "\n    ")) }
        return lines.joined(separator: "\n") + "\n"
    }.joined(separator: "\n")
}

func readBody(_ argument: String) throws -> Data {
    guard argument.hasPrefix("@") else { return Data(argument.utf8) }
    let path = String(argument.dropFirst())
    return path == "-" ? FileHandle.standardInput.readDataToEndOfFile() : try Data(contentsOf: URL(fileURLWithPath: path))
}

func http(_ arguments: [String]) throws -> Int32 {
    var positional: [String] = [], headers: [String: String] = [:], body: Data?, showHead = false
    var rest = arguments[...]
    while let argument = rest.popFirst() {
        switch argument {
        case "-H":
            guard let header = rest.popFirst(), let colon = header.firstIndex(of: ":") else { fail("-H needs 'Name: value'.", code: 2) }
            headers[String(header[..<colon])] = header[header.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        case "-d":
            guard let value = rest.popFirst() else { fail("-d needs a value.", code: 2) }
            body = try readBody(value)
        case "-i": showHead = true
        default: positional.append(argument)
        }
    }
    guard positional.count == 3 else { fail("Usage: akv http ENTRY METHOD URL [-H 'Name: value'] [-d DATA] [-i]", code: 2) }
    var request = AgentRequest(.http)
    request.entries = [positional[0]]
    request.http = HTTPCall(method: positional[1], url: positional[2], headers: headers, body: body)
    guard let result = try ask(request).http else { fail("The app sent no answer.") }
    if showHead {
        print("HTTP \(result.status)")
        for (name, value) in result.headers.sorted(by: { $0.key < $1.key }) { print("\(name): \(value)") }
        print("")
        fflush(stdout)
    }
    FileHandle.standardOutput.write(result.body)
    if result.status >= 400 {
        FileHandle.standardError.write(Data("\nakv: the server answered \(result.status)\n".utf8))
        return 22
    }
    return 0
}

nonisolated(unsafe) var childPID: pid_t = 0

func run(_ arguments: [String]) throws -> Int32 {
    var request = AgentRequest(.run), files: [String] = []
    var rest = arguments[...]
    while let argument = rest.popFirst() {
        if argument == "--" { request.command = Array(rest); break }
        guard let value = rest.popFirst() else { fail("\(argument) needs a value.", code: 2) }
        switch argument {
        case "-e": request.entries.append(value)
        case "--file": files.append(value)
        default: fail("Unknown option \(argument). Put -- before the command.", code: 2)
        }
    }
    guard !request.entries.isEmpty, !request.command.isEmpty else { fail("Usage: akv run -e ENTRY -- COMMAND", code: 2) }
    request.directory = FileManager.default.currentDirectoryPath
    let values = try ask(request).values ?? []

    var environment = ProcessInfo.processInfo.environment
    for field in values { environment[field.name] = field.value }
    var folder: URL?
    defer { if let folder { try? FileManager.default.removeItem(at: folder) } }
    for name in files {
        guard let field = values.first(where: { $0.name == name }) else { fail("There's no field named \(name).", code: 2) }
        if folder == nil {
            let new = FileManager.default.temporaryDirectory.appendingPathComponent("akv-" + UUID().uuidString)
            try FileManager.default.createDirectory(at: new, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            folder = new
        }
        let file = folder!.appendingPathComponent(name)
        guard FileManager.default.createFile(atPath: file.path, contents: Data(field.value.utf8), attributes: [.posixPermissions: 0o600]) else {
            throw VaultError("Couldn't write a temporary file.")
        }
        environment[name] = file.path
    }

    // Both ends of the pipes are close-on-exec; the spawn actions hand the child only its own output ends.
    let pipes = [Pipe(), Pipe()]
    for pipe in pipes {
        _ = fcntl(pipe.fileHandleForReading.fileDescriptor, F_SETFD, FD_CLOEXEC)
        _ = fcntl(pipe.fileHandleForWriting.fileDescriptor, F_SETFD, FD_CLOEXEC)
    }
    var actions: posix_spawn_file_actions_t?
    posix_spawn_file_actions_init(&actions)
    posix_spawn_file_actions_adddup2(&actions, pipes[0].fileHandleForWriting.fileDescriptor, 1)
    posix_spawn_file_actions_adddup2(&actions, pipes[1].fileHandleForWriting.fileDescriptor, 2)
    var attributes: posix_spawnattr_t?
    posix_spawnattr_init(&attributes)
    var defaults = sigset_t()
    sigemptyset(&defaults)
    for name in [SIGINT, SIGTERM, SIGHUP] { sigaddset(&defaults, name) }
    posix_spawnattr_setsigdefault(&attributes, &defaults)
    posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSIGDEF))
    // Ctrl-C reaches the child directly. Stay alive to clean up, and pass on requests to stop.
    signal(SIGINT, SIG_IGN)
    for name in [SIGTERM, SIGHUP] { signal(name) { if childPID > 0 { kill(childPID, $0) } } }

    var argv: [UnsafeMutablePointer<CChar>?] = request.command.map { strdup($0) } + [nil]
    var envp: [UnsafeMutablePointer<CChar>?] = environment.map { strdup("\($0.key)=\($0.value)") } + [nil]
    let status = posix_spawnp(&childPID, request.command[0], &actions, &attributes, &argv, &envp)
    guard status == 0 else { throw VaultError("Couldn't run \(request.command[0]): \(String(cString: strerror(status)))") }

    let readers = DispatchGroup()
    for (pipe, output) in zip(pipes, [FileHandle.standardOutput, .standardError]) {
        try pipe.fileHandleForWriting.close()
        readers.enter()
        Thread.detachNewThread {
            var redactor = Redactor(fields: values)
            while case let chunk = pipe.fileHandleForReading.availableData, !chunk.isEmpty {
                try? output.write(contentsOf: redactor.process(chunk))
            }
            try? output.write(contentsOf: redactor.finish())
            readers.leave()
        }
    }
    var result: Int32 = 0
    while waitpid(childPID, &result, 0) < 0, errno == EINTR {}
    childPID = 0
    // A background process may keep the pipe open after the command ends; don't wait for it forever.
    _ = readers.wait(timeout: .now() + 2)
    let signalNumber = result & 0x7f
    return signalNumber == 0 ? (result >> 8) & 0xff : 128 + signalNumber
}

signal(SIGPIPE, SIG_IGN)
let arguments = Array(CommandLine.arguments.dropFirst())
do {
    switch arguments.first {
    case "list": print(describe(try ask(AgentRequest(.list)).entries ?? []), terminator: "")
    case "http": exit(try http(Array(arguments.dropFirst())))
    case "run": exit(try run(Array(arguments.dropFirst())))
    case "mcp": runMCP()
    case nil, "help", "-h", "--help": print(usage)
    default: fail("Unknown command. Run `akv help`.", code: 2)
    }
} catch { fail(error.localizedDescription) }
