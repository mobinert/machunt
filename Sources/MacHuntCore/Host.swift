import Foundation
import Security
import CryptoKit
import Darwin

public struct CommandResult {
    public var code: Int32
    public var output: String
    public init(_ code: Int32, _ output: String) { self.code = code; self.output = output }
}

public struct SigningInfo {
    public var kind: String
    public var team, identifier: String?
    /// True when a local ticket satisfied Security's notarization requirement.
    /// An absent local ticket cannot establish that Apple never notarized the program.
    public var notarizedOffline: Bool?
    public init(kind: String, team: String? = nil, identifier: String? = nil, notarizedOffline: Bool? = nil) {
        self.kind = kind; self.team = team; self.identifier = identifier; self.notarizedOffline = notarizedOffline
    }
    public init(_ kind: String, team: String? = nil, identifier: String? = nil, notarizedOffline: Bool? = nil) {
        self.init(kind: kind, team: team, identifier: identifier, notarizedOffline: notarizedOffline)
    }
}

public struct Host {
    public var home: String
    public var isRoot: Bool
    public var run: (String,[String]) -> CommandResult
    public var read: (String) -> Data?
    public var list: (String) -> [String]?
    public var exists: (String) -> Bool
    public var modified: (String) -> Date?
    public var signature: (String) -> SigningInfo
    public var sha256: (String) -> String?

    // Defaults model an unavailable host so a fixture can never fall through to the running Mac.
    public init(home: String = "/Users/example", isRoot: Bool = false,
                run: @escaping (String,[String]) -> CommandResult = { _,_ in CommandResult(127,"") },
                read: @escaping (String) -> Data? = { _ in nil },
                list: @escaping (String) -> [String]? = { _ in nil },
                exists: @escaping (String) -> Bool = { _ in false },
                modified: @escaping (String) -> Date? = { _ in nil },
                signature: @escaping (String) -> SigningInfo = { _ in SigningInfo("unknown") },
                sha256: @escaping (String) -> String? = { _ in nil }) {
        self.home = home; self.isRoot = isRoot; self.run = run; self.read = read; self.list = list
        self.exists = exists; self.modified = modified; self.signature = signature; self.sha256 = sha256
    }

    public static func live() -> Host {
        let files = FileManager.default
        var signatures = [String:SigningInfo]()
        var hashes = [String:String]()
        return Host(home: files.homeDirectoryForCurrentUser.path, isRoot: geteuid() == 0,
                    run: runLocalCommand,
                    read: { readFile($0, limit: 8 * 1024 * 1024) },
                    list: { try? files.contentsOfDirectory(atPath: $0).sorted() },
                    exists: { files.fileExists(atPath: $0) },
                    modified: { (try? files.attributesOfItem(atPath: $0))?[.modificationDate] as? Date },
                    signature: { path in
                        if let cached = signatures[path] { return cached }
                        let result = inspectSignature(path)
                        signatures[path] = result
                        return result
                    }, sha256: { path in
                        if let cached = hashes[path] { return cached }
                        guard let bytes = readFile(path, limit: 64 * 1024 * 1024) else { return nil }
                        let hash = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
                        hashes[path] = hash
                        return hash
                    })
    }
}

private func readFile(_ path: String, limit: Int) -> Data? {
    let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return nil }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var metadata = stat()
    guard fstat(fd, &metadata) == 0, (metadata.st_mode & S_IFMT) == S_IFREG,
          metadata.st_size <= limit else { return nil }
    do {
        let bytes = try handle.read(upToCount: limit + 1) ?? Data()
        return bytes.count <= limit ? bytes : nil
    } catch { return nil }
}

private func runLocalCommand(_ command: String, _ args: [String]) -> CommandResult {
    let directories = ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/libexec", "/usr/libexec/ApplicationFirewall"]
    let paths = command.hasPrefix("/") ? [command] : directories.map { $0 + "/" + command }
    guard let path = paths.first(where: { FileManager.default.isExecutableFile(atPath: $0) }),
          directories.contains(URL(fileURLWithPath: path).deletingLastPathComponent().path) else {
        return CommandResult(127, "")
    }
    let task = Process()
    task.executableURL = URL(fileURLWithPath: path)
    task.arguments = args
    task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "HOME": NSHomeDirectory()]
    let pipe = Pipe()
    task.standardOutput = pipe
    task.standardError = path == "/usr/bin/security" && args.first == "dump-trust-settings" ? pipe : FileHandle.nullDevice
    task.standardInput = FileHandle.nullDevice
    do { try task.run() } catch { return CommandResult(126, "") }
    let reader = pipe.fileHandleForReading
    let fd = reader.fileDescriptor
    _ = fcntl(fd, F_SETFL, O_NONBLOCK)
    let deadline = ProcessInfo.processInfo.systemUptime + (path == "/usr/bin/log" ? 12 : 4)
    var bytes = Data()
    var chunk = [UInt8](repeating: 0, count: 32768)
    var failure: Int32?
    while true {
        let n = Darwin.read(fd, &chunk, chunk.count)
        if n > 0 { bytes.append(contentsOf: chunk.prefix(n)) }
        if n == 0 && !task.isRunning { break }
        if bytes.count > 4 * 1024 * 1024 { failure = 75; break }
        if ProcessInfo.processInfo.systemUptime >= deadline { failure = 124; break }
        if n < 0 && errno != EAGAIN && errno != EINTR { failure = 74; break }
        if n <= 0 {
            var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            _ = poll(&descriptor, 1, 20)
        }
    }
    if failure != nil && task.isRunning { kill(task.processIdentifier, SIGKILL) }
    task.waitUntilExit()
    return CommandResult(failure ?? task.terminationStatus, String(decoding: bytes.prefix(4 * 1024 * 1024), as: UTF8.self))
}

private func inspectSignature(_ path: String) -> SigningInfo {
    var code: SecStaticCode?
    // CSCommon.h declares kSecCSNoNetworkAccess in its anonymous flags enum.
    // Some Command Line Tools SDKs omit that enumerator from their Swift overlay.
    let flags = SecCSFlags(rawValue: 1 << 29)
    guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess,
          let code else { return SigningInfo("unknown") }
    let status = SecStaticCodeCheckValidity(code, flags, nil)
    if status == errSecCSUnsigned { return SigningInfo("unsigned") }
    guard status == errSecSuccess else {
        return SigningInfo(status == errSecCSSignatureFailed || status == errSecCSBadResource ? "invalid" : "unknown")
    }
    var info: CFDictionary?
    guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let data = info as? [String:Any] else { return SigningInfo("unknown") }
    let team = data[kSecCodeInfoTeamIdentifier as String] as? String
    let identifier = data[kSecCodeInfoIdentifier as String] as? String
    func matches(_ expression: String) -> Bool {
        var requirement: SecRequirement?
        return SecRequirementCreateWithString(expression as CFString, [], &requirement) == errSecSuccess
            && SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess
    }
    let kind: String
    if matches("anchor apple") { kind = "apple" }
    else if matches("anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists") { kind = "developerID" }
    else if let raw = data[kSecCodeInfoFlags as String] as? NSNumber, raw.uint32Value & 2 != 0 { kind = "adhoc" }
    else { kind = "signed" }
    let localTicket: Bool? = kind == "developerID" && matches("notarized") ? true : nil
    return SigningInfo(kind, team: team, identifier: identifier, notarizedOffline: localTicket)
}
