import Foundation
import VaultCore

/// A small MCP server: one JSON-RPC message per line.
///
/// It has no tool for running commands on purpose. An MCP server runs outside the agent's sandbox,
/// so commands go through `akv run` in the agent's own shell instead.
func runMCP() {
    while let line = readLine() {
        guard let message = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
              let id = message["id"], let method = message["method"] as? String else { continue }
        let parameters = message["params"] as? [String: Any] ?? [:]
        var reply: [String: Any] = ["jsonrpc": "2.0", "id": id]
        switch method {
        case "initialize":
            reply["result"] = [
                "protocolVersion": parameters["protocolVersion"] as? String ?? "2025-06-18",
                "capabilities": ["tools": [String: Any]()],
                "serverInfo": ["name": "agent-key-vault", "version": "0.1.0"],
                "instructions": """
                    Agent Key Vault holds the user's API keys. Check list_entries before asking the user for a key. \
                    Use http_request with {{FIELD}} placeholders; you never see the values. For command line tools that need a key, \
                    run `\(CommandLine.arguments[0]) run -e ENTRY -- COMMAND` in your shell. Never try to print or copy a value.
                    """,
            ]
        case "ping": reply["result"] = [String: Any]()
        case "tools/list": reply["result"] = ["tools": tools]
        case "tools/call":
            var result: [String: Any]
            do {
                let text = try call(parameters["name"] as? String ?? "", parameters["arguments"] as? [String: Any] ?? [:])
                result = ["content": [["type": "text", "text": text]]]
            } catch {
                result = ["content": [["type": "text", "text": error.localizedDescription]], "isError": true]
            }
            reply["result"] = result
        default: reply["error"] = ["code": -32601, "message": "Method not found"]
        }
        guard let data = try? JSONSerialization.data(withJSONObject: reply, options: .withoutEscapingSlashes) else { continue }
        FileHandle.standardOutput.write(data + Data("\n".utf8))
    }
}

private let tools: [[String: Any]] = [
    [
        "name": "list_entries",
        "description": "List the user's API keys and credentials you can use: names, field names, allowed hosts and notes. Never returns values.",
        "inputSchema": ["type": "object", "properties": [String: Any]()],
        "annotations": ["readOnlyHint": true, "openWorldHint": false],
    ],
    [
        "name": "http_request",
        "description": """
            Make an HTTPS request using a stored key you never see. Write {{FIELD}} where the value goes, in the URL or a header, \
            for example Authorization: Bearer {{API_KEY}}. For basic auth use Basic {{basic USER_FIELD:PASSWORD_FIELD}}. \
            Only the entry's allowed hosts work. Redirects aren't followed. The user may be asked to approve.
            """,
        "inputSchema": [
            "type": "object",
            "properties": [
                "entry": ["type": "string", "description": "Entry name from list_entries"],
                "method": ["type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]],
                "url": ["type": "string"],
                "headers": ["type": "object", "additionalProperties": ["type": "string"]],
                "body": ["type": "string"],
            ] as [String: Any],
            "required": ["entry", "method", "url"],
        ] as [String: Any],
        "annotations": ["readOnlyHint": false, "destructiveHint": true, "openWorldHint": true],
    ],
]

private func call(_ name: String, _ arguments: [String: Any]) throws -> String {
    switch name {
    case "list_entries": return describe(try ask(AgentRequest(.list)).entries ?? [])
    case "http_request":
        guard let entry = arguments["entry"] as? String, let method = arguments["method"] as? String, let url = arguments["url"] as? String else {
            throw VaultError("entry, method and url are required.")
        }
        var request = AgentRequest(.http)
        request.entries = [entry]
        request.http = HTTPCall(method: method, url: url, headers: arguments["headers"] as? [String: String] ?? [:],
                                body: (arguments["body"] as? String).map { Data($0.utf8) })
        guard let result = try ask(request).http else { throw VaultError("The app sent no answer.") }
        let type = result.headers.first { $0.key.lowercased() == "content-type" }?.value ?? "unknown type"
        let limit = 200_000
        let cut = result.body.count > limit ? "\n… cut at \(limit) of \(result.body.count) bytes" : ""
        guard let text = String(data: result.body, encoding: .utf8) else { return "HTTP \(result.status) (\(type))\n\(result.body.count) bytes that aren't text" }
        let location = result.headers.first { $0.key.lowercased() == "location" }.map { "\nLocation: \($0.value)" } ?? ""
        return "HTTP \(result.status) (\(type))\(location)\n\n" + String(decoding: text.utf8.prefix(limit), as: UTF8.self) + cut
    default: throw VaultError("Unknown tool.")
    }
}
