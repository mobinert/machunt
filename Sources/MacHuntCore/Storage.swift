import Foundation
import Darwin

public struct MacHuntError: LocalizedError {
    public let errorDescription: String?
    public init(_ message: String) { errorDescription = message }
}

public enum JSONFile {
    public static func data<T: Encodable>(_ object: T) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(object)
    }
}

// Open the temporary file with its final permissions before storing any data.
enum PrivateFile {
    static func write(_ data: Data, to destination: URL) throws {
        let temporary = destination.deletingLastPathComponent().appendingPathComponent(".machunt-write-" + UUID().uuidString)
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue:errno) ?? .EIO) }
        defer { _ = unlink(temporary.path) }
        let handle = FileHandle(fileDescriptor:fd, closeOnDealloc:true)
        try handle.write(contentsOf:data)
        try handle.close()
        guard rename(temporary.path,destination.path) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue:errno) ?? .EIO)
        }
    }
}

public struct ScanStore {
    public let directory: URL
    private let files = FileManager.default
    public init(directory: URL) { self.directory = directory }
    struct Candidate: Codable {
        let snapshot: Snapshot
        let parent: String?
    }

    private func withLock<T>(_ body: () throws -> T) throws -> T {
        try files.createDirectory(at: directory, withIntermediateDirectories:true, attributes:[.posixPermissions:0o700])
        let fd = open(directory.appendingPathComponent("state.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw MacHuntError("Cannot open the local baseline store.") }
        defer { close(fd) }
        guard flock(fd, LOCK_EX) == 0 else { throw MacHuntError("Cannot lock the local baseline store.") }
        defer { _ = flock(fd, LOCK_UN) }
        let ignore = directory.appendingPathComponent(".gitignore")
        if !files.fileExists(atPath:ignore.path) {
            // A custom state directory can live inside a checkout. Protect only files managed here.
            let patterns = "/state.lock\n/baseline.json\n/latest.json\n/????????-????-????-????-????????????.json\n/.machunt-write-*\n"
            do { try Data(patterns.utf8).write(to:ignore,options:.withoutOverwriting) }
            catch let error as CocoaError where error.code == .fileWriteFileExists { }
        }
        return try body()
    }

    private func load<T:Decodable>(_ type: T.Type, _ name: String) throws -> T? {
        let url = directory.appendingPathComponent(name)
        guard files.fileExists(atPath:url.path) else { return nil }
        return try JSONDecoder().decode(type, from:Data(contentsOf:url))
    }

    public func baseline() throws -> Snapshot? {
        guard files.fileExists(atPath:directory.path) else { return nil }
        return try withLock { try load(Snapshot.self,"baseline.json") }
    }

    public func saveCandidate(_ scan: Snapshot, comparedWith parent: String?) throws {
        try withLock {
            guard UUID(uuidString:scan.id) != nil else { throw MacHuntError("Invalid scan ID.") }
            // Only the fields used for comparison belong in long-lived local state.
            var compact = scan
            compact.modules = scan.modules.compactMap { module in
                guard let keys = GuidedAnalysis.tracked[module.module] else { return nil }
                let observations = module.observations.map { item in
                    Observation(item.id, item.label, fields:item.fields.filter { keys.contains($0.key) })
                }
                return CollectionResult(module.module,module.title,status:module.status,observations:observations)
            }
            let candidate = Candidate(snapshot:compact, parent:parent)
            try PrivateFile.write(JSONFile.data(candidate),to:directory.appendingPathComponent(scan.id + ".json"))
            try PrivateFile.write(JSONFile.data(scan.id),to:directory.appendingPathComponent("latest.json"))
        }
    }

    public func accept(_ requested: String? = nil) throws -> String {
        try withLock {
            let latest = try load(String.self,"latest.json")
            guard let id = requested ?? latest, UUID(uuidString:id) != nil,
                  let candidate = try load(Candidate.self,id + ".json") else {
                throw MacHuntError("Review a completed local scan before accepting it.")
            }
            let old = try load(Snapshot.self,"baseline.json")
            if old?.id == id { return id }
            if let old, old.scope != candidate.snapshot.scope {
                throw MacHuntError("This baseline was created with a different permission level. Use a separate MACHUNT_STATE_DIR or repeat the original scan context.")
            }
            guard candidate.parent == old?.id else { throw MacHuntError("The accepted baseline changed. Run a fresh scan and review it first.") }
            var new = candidate.snapshot
            guard new.modules.contains(where:{ $0.status != .unavailable }) else { throw MacHuntError("This scan has no readable comparison sources.") }
            for (index, module) in new.modules.enumerated() {
                guard let prior = old?.modules.first(where:{ $0.module == module.module }) else { continue }
                if module.status == .unavailable { new.modules[index] = prior; continue }
                var observations = GuidedAnalysis.index(module.observations)
                for item in prior.observations {
                    if var observed = observations[item.id] {
                        let fresh = observed.fields.filter { $0.value != "unknown" }
                        let sameBytes = fresh["hash"].map { !$0.isEmpty && $0 == item.fields["hash"] } == true
                        let sameTarget = fresh["target"] != nil && fresh["target"] == item.fields["target"]
                        let sameSigning = fresh["signing"] == nil || fresh["signing"] == item.fields["signing"]
                        if sameBytes && sameTarget && sameSigning {
                            observed.fields = item.fields.merging(fresh) { _, value in value }
                        } else {
                            observed.fields = fresh
                        }
                        observations[item.id] = observed
                    } else if module.status == .partial { observations[item.id] = item }
                }
                new.modules[index].observations = observations.values.sorted { $0.id < $1.id }
            }
            try PrivateFile.write(JSONFile.data(new),to:directory.appendingPathComponent("baseline.json"))
            return id
        }
    }
}
