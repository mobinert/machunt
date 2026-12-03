import Foundation

public enum Severity: String, Codable, CaseIterable {
    case info, low, medium, high, critical
    public var rank: Int { Self.allCases.firstIndex(of: self)! }

    public init(from decoder: Decoder) throws {
        let value = try decoder.singleValueContainer()
        let word = try value.decode(String.self)
        switch word {
        case "med": self = .medium
        case "crit": self = .critical
        default:
            guard let level = Self(rawValue:word) else {
                throw DecodingError.dataCorruptedError(in:value,debugDescription:"Unknown severity.")
            }
            self = level
        }
    }
}
public enum Confidence: String, Codable { case low, medium, high }
public enum Coverage: String, Codable { case complete, partial, unavailable }

public struct Observation: Codable, Equatable {
    public var id, label: String
    public var fields: [String:String]
    public var severity: Severity
    public var explanation, guidance: String
    public var confidence: Confidence

    public init(_ id: String, _ label: String, fields: [String:String] = [:], severity: Severity = .info,
                explanation: String = "", guidance: String = "", confidence: Confidence = .medium) {
        self.id = id
        self.label = label
        self.fields = fields
        self.severity = severity
        self.explanation = explanation
        self.guidance = guidance
        self.confidence = confidence
    }
}

public struct CollectionResult: Codable, Equatable {
    public var module, title: String
    public var status: Coverage
    public var observations: [Observation]
    public var note: String

    public init(_ module: String, _ title: String, status: Coverage = .complete,
                observations: [Observation] = [], note: String = "") {
        self.module = module
        self.title = title
        self.status = status
        self.observations = observations
        self.note = note
    }
}

public struct Finding: Codable, Equatable {
    public var id, title, explanation, guidance: String
    public var severity: Severity
    public var confidence: Confidence
    public var module: String
    public var evidence: [String:String]
}

public struct ScanReport: Codable, Equatable {
    public let schemaVersion: Int
    public var scannedAt: String
    public var modules: [CollectionResult]
    public var findings: [Finding]
    public var isSample, isShared: Bool
}
