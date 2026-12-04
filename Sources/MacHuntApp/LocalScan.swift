import AppKit
import Foundation
import MacHuntCore

enum ScanType {
    case local, sample
}

struct LocalReport {
    let scan: ScanReport
    let directory: URL
    let scanID: UUID?

    var html: URL { directory.appendingPathComponent("report.html") }

    static func load(from directory: URL, type: ScanType, limited: Bool) throws -> LocalReport {
        let data = try Data(contentsOf: directory.appendingPathComponent("report.json"))
        let scan = try JSONDecoder().decode(ScanReport.self, from: data)
        guard scan.schemaVersion == 3, scan.isSample == (type == .sample),
              scan.isShared == limited, !scan.modules.isEmpty else { throw LocalError.invalidReport }
        for file in ["report.html", "report.txt"] {
            let path = directory.appendingPathComponent(file).path
            guard FileManager.default.isReadableFile(atPath: path) else { throw LocalError.invalidReport }
        }
        struct Receipt: Decodable { let scanID: UUID? }
        let id = try JSONDecoder().decode(Receipt.self, from: data).scanID
        return LocalReport(scan: scan, directory: directory, scanID: scan.isSample || scan.isShared ? nil : id)
    }
}

enum LocalError: LocalizedError {
    case missingEngine, missingNetworkRestriction, failed, cancelled, invalidReport

    var errorDescription: String? {
        switch self {
        case .missingEngine: return "The scanner is missing from this copy of MacHunt. Reinstall the complete app."
        case .missingNetworkRestriction: return "The local network restriction is unavailable. This scan cannot start."
        case .failed: return "The scanner could not finish. Check the available space on your Mac and try again."
        case .cancelled: return "Scan cancelled."
        case .invalidReport: return "The scanner produced an incomplete or incompatible report. Try scanning again."
        }
    }
}

/// One invocation of the fixed scanner bundled with the app. Never search PATH for a helper.
final class LocalJob {
    private let lock = NSLock()
    private var process: Process?
    private var stopped = false

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    func cancel() {
        lock.lock()
        defer { lock.unlock() }
        stopped = true
        if let process, process.isRunning { process.terminate() }
    }

    func execute(_ arguments: [String]) throws {
        let helper = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/machunt")
        guard FileManager.default.isExecutableFile(atPath: helper.path) else { throw LocalError.missingEngine }
        let command = Process()
        let sandbox = URL(fileURLWithPath: "/usr/bin/sandbox-exec")
        guard FileManager.default.isExecutableFile(atPath: sandbox.path) else { throw LocalError.missingNetworkRestriction }
        command.executableURL = sandbox
        let policy = #"(version 1) (allow default) (deny network-outbound (remote ip "*:*")) (deny network-inbound (local ip "*:*"))"#
        command.arguments = ["-p", policy, helper.path] + arguments
        command.standardInput = FileHandle.nullDevice
        command.standardError = FileHandle.nullDevice
        command.standardOutput = FileHandle.nullDevice
        command.environment = ["HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
        lock.lock()
        if stopped { lock.unlock(); throw LocalError.cancelled }
        do { try command.run() } catch {
            lock.unlock()
            throw LocalError.failed
        }
        process = command
        lock.unlock()
        command.waitUntilExit()
        lock.lock()
        process = nil
        let wasCancelled = stopped
        lock.unlock()
        if wasCancelled { throw LocalError.cancelled }
        guard command.terminationReason == .exit && command.terminationStatus == 0 else { throw LocalError.failed }
    }

    func scan(_ type: ScanType, destination: URL, limited: Bool, deep: Bool = false) throws -> LocalReport {
        var arguments = [type == .sample ? "demo" : "check", "--output", destination.path]
        if limited { arguments.append("--redact") }
        if deep && type == .local { arguments.append("--deep") }
        try execute(arguments)
        return try LocalReport.load(from: destination, type: type, limited: limited)
    }

    static func verifyDemo(at destination: URL) throws {
        let report = try LocalJob().scan(.sample, destination: destination, limited: false)
        guard report.scan.findings.count == 1, let finding = report.scan.findings.first,
              finding.evidence["oldTeam"] == "DEMO-SHELF", finding.evidence["newTeam"] == "DEMO-IMPORT",
              report.scan.modules.contains(where: { $0.status == .unavailable }) else {
            throw LocalError.invalidReport
        }
    }
}
