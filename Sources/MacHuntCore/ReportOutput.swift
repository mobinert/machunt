import Foundation

public enum ReportOutput {
    public static func text(_ report: ScanReport) -> String {
        var lines = ["MacHunt 3 · " + (report.isSample ? "Example scan" : "Local scan"), report.scannedAt,
                     "What needs my attention?", "\(report.findings.count) findings"]
        for (i, f) in report.findings.enumerated() {
            lines.append("\n\(i + 1). [\(f.severity.rawValue)] \(f.title)")
            lines.append(f.explanation)
            lines.append(f.guidance)
            for k in f.evidence.keys.sorted() { lines.append("  " + k + " = " + (f.evidence[k] ?? "")) }
        }
        lines.append("\nCheck coverage")
        for m in report.modules { lines.append("\(m.title) — \(m.status.rawValue)" + (m.note.isEmpty ? "" : " · " + m.note)) }
        return lines.joined(separator:"\n") + "\n"
    }

    public static func json(_ report: ScanReport, host: String, privileged: Bool, reportFile: String) throws -> Data {
        var obj = try JSONSerialization.jsonObject(with:JSONFile.data(report)) as! [String:Any]
        let counts = Dictionary(uniqueKeysWithValues: Severity.allCases.filter { $0 != .info }.map { level in
            (level.rawValue, report.findings.filter { $0.severity == level }.count)
        })
        let score = max(0,100 - 30 * counts["critical",default:0] - 12 * counts["high",default:0]
                        - 4 * counts["medium",default:0] - counts["low",default:0])
        obj["tool"] = "machunt"
        obj["host"] = report.isShared ? "[redacted]" : host
        obj["privileged"] = privileged
        obj["scanned_at"] = report.scannedAt
        obj["report_file"] = report.isShared ? "report.txt" : reportFile
        obj["counts"] = counts
        obj["score"] = score
        obj["grade"] = score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F"
        var findings = obj["findings"] as? [[String:Any]] ?? []
        for i in findings.indices {
            let f = report.findings[i]
            let category = ["changed","added","removed"].first { f.id.hasPrefix(f.module + "." + $0 + ":") } ?? "observed"
            findings[i]["ruleID"] = f.module + "." + category
            findings[i]["message"] = f.title
            findings[i]["severityLevel"] = f.severity.rawValue
            findings[i]["severity"] = f.severity == .critical ? "crit" : f.severity == .medium ? "med" : f.severity.rawValue
        }
        obj["findings"] = findings
        return try JSONSerialization.data(withJSONObject:obj,options:[.prettyPrinted,.sortedKeys,.withoutEscapingSlashes])
    }

    public static func write(_ report: ScanReport, to directory: URL, host: String, privileged: Bool) throws {
        let fm = FileManager.default
        guard !fm.fileExists(atPath:directory.path) else { throw MacHuntError("Choose a new report directory. A file or folder already exists there.") }
        let parent = directory.deletingLastPathComponent()
        try fm.createDirectory(at:parent,withIntermediateDirectories:true)
        let scratch = parent.appendingPathComponent(".machunt-" + UUID().uuidString)
        try fm.createDirectory(at:scratch,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer { try? fm.removeItem(at:scratch) }
        try text(report).write(to:scratch.appendingPathComponent("report.txt"),atomically:false,encoding:.utf8)
        try json(report,host:host,privileged:privileged,reportFile:"report.txt").write(to:scratch.appendingPathComponent("report.json"))
        try ReportHTML.render(report).write(to:scratch.appendingPathComponent("report.html"),atomically:false,encoding:.utf8)
        try fm.moveItem(at:scratch,to:directory)
    }
}
