import Foundation

public struct Snapshot: Codable, Equatable {
    public var id: String
    public var scannedAt: String
    public var modules: [CollectionResult]
    public var scope: String?

    public init(id: String, scannedAt: String, modules: [CollectionResult], scope: String? = nil) {
        self.id = id; self.scannedAt = scannedAt; self.modules = modules; self.scope = scope
    }
}

public enum GuidedAnalysis {
    static let tracked: [String:[String]] = [
        "launch-items": ["target","hash","team","signing","identifier"],
        "entitlements": ["target","team","capabilities"],
        "privileged-helpers": ["target","hash","team","signing"],
        "native-hosts": ["target","team","signing","origins"],
        "background-items": ["target","team"]
    ]

    static func index(_ observations: [Observation]) -> [String:Observation] {
        Dictionary(observations.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
    }

    public static func report(_ current: Snapshot, baseline: Snapshot?, isSample: Bool = false) -> ScanReport {
        var modules = current.modules
        var findings: [Finding] = []
        let receipts = current.modules.first { $0.module == "receipts" }?.observations ?? []
        let receiptsByTarget = Dictionary(receipts.compactMap { item -> (String,Observation)? in
            guard let target = item.fields["target"] else { return nil }
            return (target, item)
        }, uniquingKeysWith: { first, _ in first })
        let comparable = current.scope == baseline?.scope ? baseline : nil
        let previous = comparable?.modules ?? []
        for module in current.modules {
            guard module.status != .unavailable else { continue }
            let before = previous.first { $0.module == module.module && $0.status != .unavailable }
            let old = index(before?.observations ?? [])
            let observed = index(module.observations)
            for item in observed.values {
                var finding: Finding?
                if let before, let keys = tracked[module.module] {
                    if let older = old[item.id] {
                        finding = changed(module.module, older, item, keys: keys)
                    } else if before.status == .complete {
                        finding = Finding(id: module.module + ".added:" + item.id, title: "New since your review: " + item.label,
                            explanation: "This item first appeared after your accepted scan.", guidance: item.guidance.isEmpty ? "Check whether you installed or updated the named app." : item.guidance,
                            severity: .low, confidence: .high, module: module.module, evidence: item.fields)
                    }
                }
                if item.severity != .info {
                    if finding == nil {
                        finding = Finding(id: module.module + ".observed:" + item.id, title: item.label,
                            explanation: item.explanation, guidance: item.guidance, severity: item.severity,
                            confidence: item.confidence, module: module.module, evidence: item.fields)
                    } else if let level = finding?.severity, item.severity.rank > level.rank { finding?.severity = item.severity }
                }
                if var f = finding {
                    if let target = item.fields["target"], let receipt = receiptsByTarget[target] {
                        if let claim = receipt.fields["receipt"] { f.evidence["receipt"] = claim }
                        else if receipt.fields["receiptStatus"] == "unclaimed" {
                            f.evidence["receipt"] = "No installer package claimed this file."
                        }
                    }
                    f.evidence["source"] = item.id
                    findings.append(f)
                }
            }
            if before != nil, tracked[module.module] != nil, module.status == .complete {
                for item in old.values where observed[item.id] == nil {
                    findings.append(Finding(id: module.module + ".removed:" + item.id, title: "Removed since your review: " + item.label,
                        explanation: "This item was present in the accepted scan and is absent from the current inventory.",
                        guidance: "Check whether you removed or updated its app.", severity: .low, confidence: .high,
                        module: module.module, evidence: ["source":item.id]))
                }
            }
        }
        if let i = modules.firstIndex(where: { $0.module == "baseline" }) {
            modules[i].note = comparable.map { "Compared with the accepted scan from " + $0.scannedAt + "." }
                ?? (baseline == nil ? "First scan. Review the findings before accepting a baseline." : "The accepted scan used a different permission level. Use the same account and level to compare changes.")
        }
        findings = correlate(findings, modules: current.modules)
        findings.sort { $0.severity != $1.severity ? $0.severity.rank > $1.severity.rank : $0.id < $1.id }
        return ScanReport(schemaVersion: 3, scannedAt: current.scannedAt, modules: modules, findings: findings,
                          isSample: isSample, isShared: false)
    }

    // Attach evidence only when one startup entry refers to this exact executable.
    // Shared interpreters and multiple startup registrations are deliberately ambiguous.
    private static func correlate(_ findings: [Finding], modules: [CollectionResult]) -> [Finding] {
        guard let startup = modules.first(where: { $0.module == "launch-items" }) else { return findings }
        let registrations = Dictionary(grouping:startup.observations, by:{ $0.fields["target"] ?? "" })
        var combined = findings
        var consumed = Set<Int>()
        var owners = [String:Int]()
        for (index, f) in findings.enumerated() where f.module == "launch-items" {
            guard let target = f.evidence["newTarget"] ?? f.evidence["target"],
                  registrations[target]?.count == 1 else { continue }
            owners[target] = index
        }
        for m in modules where m.module == "processes" || m.module == "privileged-helpers" {
            guard m.status != .unavailable else { continue }
            for item in m.observations {
                guard let target = item.fields["target"], let i = owners[target] else { continue }
                combined[i].evidence[m.module] = m.module == "processes" ? "Observed running during this scan." : "Installed as a privileged helper."
            }
        }
        for (index, f) in findings.enumerated() where ["processes","privileged-helpers","path-indicators"].contains(f.module) {
            guard let target = f.evidence["target"] ?? f.evidence["newTarget"], let i = owners[target] else { continue }
            combined[i].evidence[f.module + " · " + f.title] = f.explanation
            if f.severity.rank > combined[i].severity.rank { combined[i].severity = f.severity }
            consumed.insert(index)
        }
        return combined.enumerated().compactMap { consumed.contains($0.offset) ? nil : $0.element }
    }

    private static func changed(_ module: String, _ old: Observation, _ new: Observation, keys: [String]) -> Finding? {
        var evidence = [String:String]()
        var differences = [String]()
        for key in keys {
            let name = key.prefix(1).uppercased() + key.dropFirst()
            let a = old.fields[key].flatMap { $0 == "unknown" ? nil : $0 }
            let b = new.fields[key].flatMap { $0 == "unknown" ? nil : $0 }
            evidence["old" + name] = a
            evidence["new" + name] = b
            if let a, let b, a != b { differences.append(key) }
        }
        guard !differences.isEmpty else { return nil }
        let identityChange = differences.contains("team") || differences.contains("signing")
        let title: String, reason: String, next: String, level: Severity
        if module == "launch-items" && differences.contains("target") {
            title = "A login helper now opens a different program"
            reason = new.label + " kept its startup entry, but its program changed." +
                (differences.contains("team") ? " The verified publisher changed too." : "")
            next = "Open System Settings → General → Login Items & Extensions. Find the helper and check whether you recognize the app and publisher."
            level = identityChange ? .high : .medium
        } else if module == "entitlements" && differences.contains("capabilities") {
            title = "An app’s declared capabilities changed"
            reason = new.label + " changed which capabilities it declares. A declaration alone does not grant access to private data."
            next = "Open System Settings → Privacy & Security to review the permissions you have actually granted."
            level = .medium
        } else if differences == ["hash"] && new.fields["signing"] == "developerID" && evidence["oldTeam"]?.isEmpty == false && evidence["oldTeam"] == evidence["newTeam"] {
            title = "A file changed under the same verified publisher"
            reason = new.label + " has new contents and the same signing team. This is consistent with an ordinary update."
            next = "Compare the change with the app’s update history."
            level = .low
        } else {
            title = identityChange ? "A publisher or signature changed" : "A reviewed item changed"
            reason = new.label + " changed since your accepted scan (" + differences.joined(separator: ", ") + ")."
            next = "Open the evidence and check whether a recent installation or update explains the change."
            level = identityChange ? .high : .medium
        }
        return Finding(id: module + ".changed:" + new.id, title: title, explanation: reason, guidance: next,
                       severity: level, confidence: .high, module: module, evidence: evidence)
    }

    public static func demo() -> ScanReport {
        let id = "/Library/LaunchAgents/org.example.photo-helper.plist"
        func scan(_ after: Bool) -> Snapshot {
            let path = after ? "/Applications/Photo Import.app/Contents/MacOS/PhotoImport" : "/Applications/Photo Shelf.app/Contents/MacOS/PhotoShelf"
            let item = Observation(id, "Photo Shelf Helper", fields: [
                "target":path, "team":after ? "DEMO-IMPORT" : "DEMO-SHELF", "signing":"developerID",
                "hash":String(repeating: after ? "b" : "a", count:64)])
            let receipt = Observation(path, "Package receipt", fields:["target":path,"receipt":after ? "org.example.photo-import" : "org.example.photo-shelf"])
            return Snapshot(id: after ? "demo-after" : "demo-before", scannedAt: after ? "2026-11-02T10:00:00Z" : "2026-11-01T10:00:00Z",
                modules:[CollectionResult("launch-items","Login helpers",observations:[item]),
                         CollectionResult("receipts","Installer receipts",observations:[receipt]),
                         CollectionResult("baseline","Changes since your review"),
                         CollectionResult("privacy-grants","Privacy permissions",status:.unavailable,note:"Permission was unavailable in this sample.")])
        }
        return report(scan(true), baseline: scan(false), isSample: true)
    }

    // Omit free-form strings, object IDs and measurements from shared data. Each of those can contain names or paths.
    public static func share(_ original: ScanReport) -> ScanReport {
        let names = [
            "posture":"Mac security settings", "launch-items":"Login helpers", "background-items":"Background items",
            "schedules":"Scheduled tasks", "profiles":"Configuration profiles", "extensions":"System extensions",
            "processes":"Running programs", "sockets":"Network connections", "network-settings":"Network settings",
            "browser-extensions":"Browser extensions", "privileged-files":"Privileged files", "recent-files":"Recently changed files",
            "shell-startup":"Shell startup", "path-indicators":"Known paths", "privacy-grants":"Privacy permissions",
            "downloads":"Downloaded apps", "baseline":"Changes since your review", "accounts":"Local accounts",
            "ssh-trust":"Remote access keys", "network-neighbors":"Network neighbors", "xprotect":"Mac security updates",
            "launch-environment":"Startup environment", "trust-settings":"Trusted certificates", "unified-log":"Recent system events",
            "receipts":"Installer receipts", "privileged-helpers":"Privileged helpers", "entitlements":"App capabilities",
            "native-hosts":"Browser companion programs"
        ]
        let modules = original.modules.compactMap { m -> CollectionResult? in
            guard let title = names[m.module] else { return nil }
            return CollectionResult(m.module, title, status:m.status)
        }
        let findings = original.findings.enumerated().compactMap { n, f -> Finding? in
            guard names[f.module] != nil else { return nil }
            return Finding(id:"finding-" + String(n + 1), title:"Review " + (modules.first { $0.module == f.module }?.title ?? "this check"),
                explanation:"This check recorded a finding. Identifying details are available in the private local report.",
                guidance:"Use the private report on the Mac to inspect the evidence.", severity:f.severity,
                confidence:f.confidence, module:f.module, evidence:[:])
        }
        return ScanReport(schemaVersion:3, scannedAt:ISO8601DateFormatter().date(from:original.scannedAt) == nil ? "Withheld" : String(original.scannedAt.prefix(10)), modules:modules,
                          findings:findings, isSample:original.isSample, isShared:true)
    }
}
