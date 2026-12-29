import Foundation

/// Replaces secret values in a stream of bytes, including values split across chunks.
///
/// This catches accidents, such as a tool printing its own key. It can't stop a command that
/// deliberately transforms a value before printing it.
public struct Redactor: Sendable {
    private struct Pattern { let bytes: [UInt8]; let marker: [UInt8] }
    private let patterns: [UInt8: [Pattern]]
    private var pending: [UInt8] = []

    public static let shortestSecret = 4

    public init(fields: [Field], extra: [String] = []) {
        var seen: [[UInt8]: String] = [:]
        let secrets = fields.filter(\.isSecret).map { ($0.name, $0.value) } + extra.map { ("SECRET", $0) }
        for (name, value) in secrets {
            for form in Self.forms(of: value) where form.utf8.count >= Self.shortestSecret {
                seen[Array(form.utf8)] = seen[Array(form.utf8)] ?? name
            }
        }
        let all = seen.map { Pattern(bytes: $0.key, marker: Array("[\($0.value) hidden]".utf8)) }
            .sorted { $0.bytes.count > $1.bytes.count }
        patterns = Dictionary(grouping: all) { $0.bytes[0] }
    }

    private static func forms(of value: String) -> [String] {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        var forms = [value, trimmed, Template.percentEncoded(value), Data(value.utf8).base64EncodedString()]
        for escapesSlashes in [true, false] {
            let encoder = JSONEncoder()
            if !escapesSlashes { encoder.outputFormatting = .withoutEscapingSlashes }
            if let json = try? encoder.encode(value) { forms.append(String(String(decoding: json, as: UTF8.self).dropFirst().dropLast())) }
        }
        return forms
    }

    public mutating func process(_ chunk: Data) -> Data {
        pending.append(contentsOf: chunk)
        return drain(isFinal: false)
    }

    public mutating func finish() -> Data { drain(isFinal: true) }

    public static func redact(_ data: Data, fields: [Field], extra: [String] = []) -> Data {
        var redactor = Redactor(fields: fields, extra: extra)
        return redactor.process(data) + redactor.finish()
    }

    private mutating func drain(isFinal: Bool) -> Data {
        var output = Data()
        output.reserveCapacity(pending.count)
        var index = 0
        scan: while index < pending.count {
            for pattern in patterns[pending[index]] ?? [] {
                let available = min(pattern.bytes.count, pending.count - index)
                var matched = 1
                while matched < available, pending[index + matched] == pattern.bytes[matched] { matched += 1 }
                if matched == pattern.bytes.count {
                    output.append(contentsOf: pattern.marker)
                    index += matched
                    continue scan
                }
                if matched == available, !isFinal { break scan }  // May continue in the next chunk.
            }
            output.append(pending[index])
            index += 1
        }
        pending.removeFirst(index)
        return output
    }
}
