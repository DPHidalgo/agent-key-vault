import Foundation

/// Fills `{{FIELD}}` and `{{basic USER_FIELD:PASSWORD_FIELD}}`.
public enum Template {
    private static let pattern = try! NSRegularExpression(
        pattern: #"\{\{\s*(?:(basic)\s+([A-Za-z_]\w*):([A-Za-z_]\w*)|([A-Za-z_]\w*))\s*\}\}"#)

    public static func percentEncoded(_ text: String) -> String {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        return text.addingPercentEncoding(withAllowedCharacters: allowed) ?? ""
    }

    /// `derived` collects values computed from secrets, which must be redacted too.
    public static func fill(
        _ text: String, fields: [Field], keepUnknown: Bool = false, derived: inout [String],
        encode: (String) -> String = { $0 }
    ) throws -> String {
        let source = text as NSString
        var result = ""
        var position = 0
        for match in pattern.matches(in: text, range: NSRange(location: 0, length: source.length)) {
            func group(_ index: Int) -> String? {
                let range = match.range(at: index)
                return range.location == NSNotFound ? nil : source.substring(with: range)
            }
            func value(_ name: String) throws -> String? {
                if let field = fields.first(where: { $0.name == name }) { return field.value }
                if keepUnknown { return nil }
                throw VaultError("There's no field named \(name). Fields: \(fields.map(\.name).joined(separator: ", ")).")
            }
            result += source.substring(with: NSRange(location: position, length: match.range.location - position))
            position = match.range.location + match.range.length
            var filled: String?
            if group(1) != nil, let user = try value(group(2)!), let password = try value(group(3)!) {
                let basic = Data("\(user):\(password)".utf8).base64EncodedString()
                derived.append(basic)
                filled = basic
            } else if let name = group(4) {
                filled = try value(name)
            }
            result += filled.map(encode) ?? source.substring(with: match.range)
        }
        return result + source.substring(from: position)
    }
}
