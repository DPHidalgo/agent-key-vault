import Darwin
import Foundation
import Security

/// Works out who is on the other end of a connection.
public enum Peer {
    /// The code hash of a signed program. It changes if a single byte of the program changes.
    public static func codeHash(of program: URL) -> Data? {
        var code: SecStaticCode?
        var info: CFDictionary?
        guard SecStaticCodeCreateWithPath(program as CFURL, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, [], &info) == errSecSuccess
        else { return nil }
        return (info as? [String: Any])?[kSecCodeInfoUnique as String] as? Data
    }

    /// True if the connected process is running exactly the program with this code hash.
    public static func matches(_ descriptor: Int32, codeHash: Data) -> Bool {
        var token = audit_token_t()
        var size = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0 else { return false }
        let attributes = [kSecGuestAttributeAudit: Data(bytes: &token, count: Int(size))] as CFDictionary
        let hash = codeHash.map { String(format: "%02x", $0) }.joined()
        var code: SecCode?
        var requirement: SecRequirement?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString("cdhash H\"\(hash)\"" as CFString, [], &requirement) == errSecSuccess
        else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    /// A best guess for display only: a program can start itself under any name.
    public static func agentName(_ descriptor: Int32) -> String {
        var pid: pid_t = 0
        var size = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0 else { return "Unknown program" }
        let known = [("claude", "Claude Code"), ("codex", "Codex"), ("cursor", "Cursor"), ("opencode", "OpenCode"), ("gemini", "Gemini")]
        var fallback: String?
        for _ in 0..<12 {
            var info = proc_bsdinfo()
            let length = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, length) == length, info.pbi_ppid > 1 else { break }
            pid = pid_t(info.pbi_ppid)
            var buffer = [CChar](repeating: 0, count: 4096)
            guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { continue }
            let path = String(cString: buffer)
            let parts = path.lowercased().split(separator: "/")
            for (key, name) in known where parts.contains(where: { $0 == key || $0 == key + ".app" || $0.hasPrefix(key + "-") }) { return name }
            let program = URL(fileURLWithPath: path).lastPathComponent
            if fallback == nil, !["zsh", "bash", "sh", "fish", "login", "env"].contains(program) { fallback = program }
        }
        return fallback ?? "Terminal"
    }
}
