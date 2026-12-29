import Foundation

public struct HTTPCall: Codable, Sendable {
    public var method: String
    public var url: String
    public var headers: [String: String]
    public var body: Data?

    public init(method: String, url: String, headers: [String: String] = [:], body: Data? = nil) {
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body
    }
}

public struct HTTPResult: Codable, Sendable {
    public var status: Int
    public var headers: [String: String]
    public var body: Data
}

/// Makes web requests on an agent's behalf. The agent writes placeholders and never receives the values.
public enum HTTPRunner {
    static let largestResponse = 20 * 1024 * 1024

    public static func allows(host: String, hosts: [String]) -> Bool {
        let host = host.lowercased()
        return hosts.contains { rule in
            let rule = rule.lowercased()
            return rule.hasPrefix("*.") ? host.hasSuffix(rule.dropFirst()) && host.count > rule.count - 1 : host == rule
        }
    }

    /// Everything that decides where a value may go is checked here, after placeholders are filled.
    public static func prepare(_ call: HTTPCall, entry: Entry) throws -> (URLRequest, derived: [String]) {
        guard !entry.hosts.isEmpty else {
            throw VaultError("“\(entry.name)” has no allowed hosts yet. Ask the user to add one in Agent Key Vault.")
        }
        var derived: [String] = []
        let text = try Template.fill(call.url, fields: entry.fields, derived: &derived, encode: Template.percentEncoded)
        guard let parts = URLComponents(string: text), let url = parts.url, let host = url.host else {
            throw VaultError("That URL isn't valid.")
        }
        guard parts.scheme?.lowercased() == "https", parts.port == nil || parts.port == 443, parts.user == nil, parts.password == nil else {
            throw VaultError("Only plain https:// URLs on the standard port are allowed.")
        }
        guard allows(host: host, hosts: entry.hosts) else {
            throw VaultError("“\(entry.name)” can only be sent to: \(entry.hosts.joined(separator: ", ")).")
        }
        let method = call.method.uppercased()
        guard ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].contains(method) else {
            throw VaultError("Unsupported method.")
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 60)
        request.httpMethod = method
        request.httpShouldHandleCookies = false
        for (name, template) in call.headers {
            // A different Host could make a shared server deliver the request to someone else's site.
            guard !["host", ":authority", "connection", "transfer-encoding", "content-length", "proxy-authorization"].contains(name.lowercased()),
                  name.range(of: #"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"#, options: .regularExpression) != nil
            else { throw VaultError("The header “\(name)” can't be set.") }
            let value = try Template.fill(template, fields: entry.fields, derived: &derived)
            guard !value.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 }) else {
                throw VaultError("The header “\(name)” has a line break or control character.")
            }
            request.setValue(value, forHTTPHeaderField: name)
        }
        if let body = call.body {
            if let text = String(data: body, encoding: .utf8) {
                let filled = try Template.fill(text, fields: entry.fields, keepUnknown: true, derived: &derived)
                guard filled == text || entry.allowsBody else {
                    throw VaultError("“\(entry.name)” doesn't allow values in request bodies. Use a header, or ask the user to turn it on.")
                }
                request.httpBody = Data(filled.utf8)
            } else {
                request.httpBody = body
            }
        }
        return (request, derived)
    }

    public static func perform(_ call: HTTPCall, entry: Entry, configuration: URLSessionConfiguration = .ephemeral) async throws -> HTTPResult {
        let (request, derived) = try prepare(call, entry: entry)
        let session = URLSession(configuration: configuration, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        func clean(_ data: Data) -> Data { Redactor.redact(data, fields: entry.fields, extra: derived) }
        func clean(_ text: String) -> String { String(decoding: clean(Data(text.utf8)), as: UTF8.self) }

        let data: Data, response: URLResponse
        do { (data, response) = try await session.data(for: request) } catch {
            throw VaultError(clean("The request failed: \(error.localizedDescription)"))
        }
        guard data.count <= largestResponse else { throw VaultError("The response is larger than 20 MB.") }
        guard let http = response as? HTTPURLResponse else { throw VaultError("The server didn't answer with HTTP.") }
        var headers: [String: String] = [:]
        for (name, value) in http.allHeaderFields { headers["\(name)"] = clean("\(value)") }
        return HTTPResult(status: http.statusCode, headers: headers, body: clean(data))
    }

    /// A redirect could carry a key to another host, so the agent gets the 3xx answer instead.
    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? { nil }
    }
}
