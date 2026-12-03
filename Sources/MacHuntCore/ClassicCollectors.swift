import Darwin
import Foundation

/// Tracks successful and inconclusive reads separately. An empty, readable source is useful evidence.
private struct Survey {
    let module: String
    let title: String
    var observations = [Observation]()
    var reads = 0
    var gaps = Set<String>()
    var detail = ""

    init(_ module: String, _ title: String) {
        self.module = module
        self.title = title
    }

    func finish() -> CollectionResult {
        let status: Coverage = gaps.isEmpty ? .complete : (reads == 0 ? .unavailable : .partial)
        let note = ([detail] + gaps.sorted()).filter { !$0.isEmpty }.joined(separator: " ")
        return CollectionResult(module, title, status: status, observations: observations, note: note)
    }
}

public enum ClassicCollectors {
    public static func collect(_ host: Host, deep: Bool) -> [CollectionResult] {
        let launch = launchItems(host)
        return [
            posture(host), launch, backgroundItems(host), schedules(host), profiles(host),
            extensions(host), processes(host), sockets(host), networkSettings(host),
            browserExtensions(host), privilegedFiles(host, deep: deep), recentFiles(host),
            shellStartup(host), indicators(host, launch: launch)
        ]
    }

    /// A failed stat can mean denial. Only conclude that an optional source is absent
    /// if a readable ancestor directory proves a path component is missing.
    static func knownAbsent(_ path: String, _ host: Host) -> Bool {
        var cursor = path as NSString
        while cursor.length > 1 {
            let parent = cursor.deletingLastPathComponent
            guard parent != cursor as String, !parent.isEmpty else { break }
            if let entries = host.list(parent) { return !entries.contains(cursor.lastPathComponent) }
            if host.exists(cursor as String) { return false }
            cursor = parent as NSString
        }
        return false
    }

    private static func entries(_ path: String, _ host: Host, _ survey: inout Survey) -> [String] {
        if let names = host.list(path) {
            survey.reads += 1
            return names.filter { !$0.isEmpty && $0 != "." && $0 != ".." && !$0.contains("/") }.sorted()
        }
        if !host.exists(path), knownAbsent(path, host) {
            survey.reads += 1
        } else {
            survey.gaps.insert("Some folders could not be listed.")
        }
        return []
    }

    private static func plist(_ data: Data?) -> [String: Any]? {
        guard let data else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any]
    }

    private static func lines(_ value: String) -> [String] {
        value.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
    }

    private static func name(_ path: String) -> String { (path as NSString).lastPathComponent }

    private static func launchRoots(_ host: Host) -> [String] {
        ["/Library/LaunchAgents", "/Library/LaunchDaemons", host.home + "/Library/LaunchAgents"]
    }

    private static func temporary(_ path: String) -> Bool {
        ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/"].contains(where: path.hasPrefix)
            || path.contains("/.Trash/")
    }

    static func posture(_ host: Host) -> CollectionResult {
        var survey = Survey("posture", "Mac security settings")
        func setting(_ key: String, _ title: String, _ path: String, _ args: [String],
                     on: String, off: String, reviewOn: Bool = false,
                     severity: Severity, guidance: String) {
            let value = host.run(path, args)
            let output = value.output.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard value.code == 0, output.hasPrefix(on) || output.hasPrefix(off) else {
                survey.gaps.insert("\(title) status was unavailable.")
                return
            }
            let enabled = output.hasPrefix(on)
            let review = enabled == reviewOn
            survey.reads += 1
            survey.observations.append(Observation(key, "\(title) is \(enabled ? "on" : "off")",
                fields: ["state": enabled ? "enabled" : "disabled"], severity: review ? severity : .info,
                explanation: review ? "The Mac reported this setting explicitly." : "",
                guidance: review ? guidance : "", confidence: .high))
        }
        setting("sip", "System Integrity Protection", "/usr/bin/csrutil", ["status"],
                on: "system integrity protection status: enabled", off: "system integrity protection status: disabled",
                severity: .high, guidance: "Check whether someone intentionally changed this Mac’s protection in Recovery.")
        setting("filevault", "FileVault", "/usr/bin/fdesetup", ["status"], on: "filevault is on", off: "filevault is off",
                severity: .medium, guidance: "Review FileVault in System Settings → Privacy & Security.")
        setting("firewall", "Firewall", "/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"],
                on: "firewall is enabled", off: "firewall is disabled",
                severity: .low, guidance: "Review Firewall in System Settings → Network.")
        setting("gatekeeper", "Gatekeeper assessments", "/usr/sbin/spctl", ["--status"],
                on: "assessments enabled", off: "assessments disabled",
                severity: .high, guidance: "Review your app security settings in System Settings → Privacy & Security.")
        setting("remote-login", "Remote Login", "/usr/sbin/systemsetup", ["-getremotelogin"],
                on: "remote login: on", off: "remote login: off", reviewOn: true,
                severity: .low, guidance: "Review allowed Remote Login users in System Settings → General → Sharing.")
        let agents = host.run("/bin/launchctl", ["list"])
        let rows = lines(agents.output)
        if agents.code == 0, rows.first?.contains("Label") == true {
            survey.reads += 1
            for row in rows.dropFirst() {
                guard let label = row.split(whereSeparator: \.isWhitespace).last else { continue }
                if ["com.apple.screensharing", "com.apple.screensharing.agent", "com.apple.RemoteDesktop.agent"]
                    .contains(String(label)) {
                    survey.observations.append(Observation(String(label), "Screen sharing component is loaded",
                        severity: .low, explanation: "A sharing agent is loaded in this launch domain.",
                        guidance: "Check Screen Sharing and Remote Management in System Settings → General → Sharing."))
                }
            }
        } else { survey.gaps.insert("The current launch domain could not be inspected.") }
        return survey.finish()
    }

    static func launchItems(_ host: Host) -> CollectionResult {
        var survey = Survey("launch-items", "Programs started automatically")
        let system = host.isRoot ? ["/System/Library/LaunchAgents", "/System/Library/LaunchDaemons"] : []
        for dir in launchRoots(host) + system {
            for file in entries(dir, host, &survey) where file.hasSuffix(".plist") {
                let path = dir + "/" + file
                guard let values = plist(host.read(path)) else {
                    survey.gaps.insert("A startup definition could not be read or decoded.")
                    continue
                }
                let target = (values["Program"] as? String) ?? (values["ProgramArguments"] as? [String])?.first
                let label = (values["Label"] as? String) ?? file
                guard let target, target.hasPrefix("/") else {
                    survey.gaps.insert("A startup definition had no resolvable absolute program path.")
                    survey.observations.append(Observation(path, label))
                    continue
                }
                let identity = host.signature(target)
                var fields = ["target": target]
                if identity.kind != "unknown" { fields["signing"] = identity.kind }
                if identity.kind == "developerID" {
                    fields["notarization"] = identity.notarizedOffline == true ? "Verified locally" : "Unconfirmed offline"
                }
                if let team = identity.team { fields["team"] = team }
                if let identifier = identity.identifier { fields["identifier"] = identifier }
                if let hash = host.sha256(target) { fields["hash"] = hash }
                if identity.kind == "unknown" { survey.gaps.insert("A startup program’s signing identity could not be read.") }
                let review = ["unsigned", "adhoc", "invalid"].contains(identity.kind) || temporary(target)
                survey.observations.append(Observation(path, label, fields: fields, severity: review ? .medium : .info,
                    explanation: review ? "This startup item uses a temporary location or a program without a verified publisher." : "",
                    guidance: review ? "Open System Settings → General → Login Items & Extensions and check whether you recognize the app." : "",
                    confidence: .high))
            }
        }
        return survey.finish()
    }

    static func backgroundItems(_ host: Host) -> CollectionResult {
        var survey = Survey("background-items", "Registered background items")
        // The registry utility can request interactive administrator authorization.
        // An ordinary scan inventories bundled helpers and leaves registration unresolved.
        guard host.isRoot else {
            survey.gaps.insert("Registration status requires an administrator. Review enabled items in System Settings → General → Login Items & Extensions.")
            for root in ["/Applications", host.home + "/Applications"] {
                for app in entries(root, host, &survey) where app.hasSuffix(".app") {
                    let helpers = root + "/" + app + "/Contents/Library/LoginItems"
                    for helper in entries(helpers, host, &survey) where helper.hasSuffix(".app") {
                        let bundle = helpers + "/" + helper
                        var fields = ["target": bundle, "app": app, "registration": "Unverified"]
                        let identity = host.signature(bundle)
                        if let team = identity.team { fields["team"] = team }
                        survey.observations.append(Observation(bundle, helper, fields: fields,
                            explanation: "This app contains a login helper. Its presence does not establish whether it is enabled."))
                    }
                }
            }
            return survey.finish()
        }
        let result = host.run("/usr/bin/sfltool", ["dumpbtm"])
        guard result.code == 0 else {
            survey.gaps.insert("The background-item registry could not be read.")
            return survey.finish()
        }
        var record = [String: String]()
        var seen = Set<String>()
        func emit() {
            defer { record.removeAll() }
            guard let title = record["Name"], !title.isEmpty else { return }
            let id = record["UUID"] ?? record["Identifier"] ?? title
            guard seen.insert(id).inserted else { return }
            var fields = record.filter { ["Developer Name", "Type", "Disposition", "Identifier"].contains($0.key) }
            if let team = record["Team Identifier"], !team.isEmpty, team != "(null)" { fields["team"] = team }
            if let raw = record["URL"], let url = URL(string: raw), url.isFileURL { fields["target"] = url.path }
            survey.observations.append(Observation(id, title, fields: fields))
        }
        let rows = lines(result.output)
        for row in rows {
            if (row.hasPrefix("#") || row.hasPrefix("Records for")) && !record.isEmpty { emit() }
            guard let colon = row.firstIndex(of: ":") else { continue }
            let key = String(row[..<colon])
            if key == "UUID", record["UUID"] != nil { emit() }
            if ["Name", "UUID", "Identifier", "Developer Name", "Type", "Disposition", "Team Identifier", "URL"].contains(key) {
                record[key] = row[row.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
        }
        emit()
        if !survey.observations.isEmpty || rows.contains(where: { $0.contains("Records for") || $0.contains("No records") }) {
            survey.reads += 1
        } else { survey.gaps.insert("The background registry did not return recognizable records.") }
        return survey.finish()
    }

    static func schedules(_ host: Host) -> CollectionResult {
        var survey = Survey("schedules", "Scheduled jobs and login hooks")
        let table = host.run("/usr/bin/crontab", ["-l"])
        if table.code == 0 {
            let records = lines(table.output).filter { !$0.hasPrefix("#") && !$0.isEmpty }
            let entries = records.filter {
                $0.range(of: #"^[A-Za-z_][A-Za-z0-9_]*\s*="#, options: .regularExpression) == nil
            }
            let jobs = entries.filter { row in
                let parts = row.split(whereSeparator: \.isWhitespace)
                if row.hasPrefix("@") {
                    return parts.count >= 2 && ["@reboot", "@yearly", "@annually", "@monthly",
                        "@weekly", "@daily", "@midnight", "@hourly"].contains(parts[0])
                }
                guard parts.count >= 6 else { return false }
                return parts.prefix(5).allSatisfy {
                    $0.range(of: #"^[a-zA-Z0-9*,/\-]+$"#, options: .regularExpression) != nil
                } && (parts[0].first?.isNumber == true || parts[0].hasPrefix("*"))
            }
            if jobs.count != entries.count {
                survey.gaps.insert("Some crontab entries could not be interpreted.")
            }
            survey.reads += 1
            if !jobs.isEmpty {
                survey.observations.append(Observation("user-cron", "Scheduled jobs for your account", fields: ["count": "\(jobs.count)"],
                    severity: .low, explanation: "Your account has a schedule that runs commands automatically.",
                    guidance: "Review your account’s crontab with the person who set up the schedule."))
            }
        } else if table.code == 1, table.output.lowercased().contains("no crontab for") {
            survey.reads += 1
        } else { survey.gaps.insert("The user crontab could not be read.") }
        for path in ["/Library/Preferences/com.apple.loginwindow.plist", "/var/root/Library/Preferences/com.apple.loginwindow.plist"] {
            if path.hasPrefix("/var/root/") && !host.isRoot { continue }
            if !host.exists(path) && knownAbsent(path, host) { survey.reads += 1; continue }
            guard let prefs = plist(host.read(path)) else { survey.gaps.insert("Login-hook settings could not be read."); continue }
            survey.reads += 1
            for key in ["LoginHook", "LogoutHook"] where prefs[key] is String {
                survey.observations.append(Observation(path + "/" + key, "A legacy \(key) is configured",
                    severity: .medium, explanation: "A legacy mechanism can run a program when a session starts or ends.",
                    guidance: "Ask the person managing this Mac whether this hook is expected."))
            }
        }
        if host.exists("/etc/crontab") {
            survey.observations.append(Observation("/etc/crontab", "System-wide cron schedule", severity: .low,
                guidance: "Review the system schedule with the person managing this Mac."))
        }
        for dir in ["/usr/lib/cron/tabs", "/var/at/tabs", "/etc/emond.d/rules", "/etc/periodic/daily",
                    "/etc/periodic/weekly", "/etc/periodic/monthly"] {
            for item in entries(dir, host, &survey) where !item.contains("SampleRules") {
                survey.observations.append(Observation(dir + "/" + item, item, fields: ["source": dir]))
            }
        }
        return survey.finish()
    }

    static func profiles(_ host: Host) -> CollectionResult {
        var survey = Survey("profiles", "Configuration profiles")
        let result = host.run("/usr/bin/profiles", ["list", "-type", "configuration", "-output", "stdout-xml"])
        guard result.code == 0 else {
            survey.gaps.insert("Configuration profile metadata was unavailable.")
            return survey.finish()
        }
        if result.output.lowercased().contains("no configuration profiles installed") { return survey.finish() }
        guard let root = plist(Data(result.output.utf8)) else {
            survey.gaps.insert("The profile list could not be decoded.")
            return survey.finish()
        }
        var seen = Set<String>()
        for value in root.values {
            guard let records = value as? [[String: Any]] else {
                survey.gaps.insert("Some profile records could not be decoded.")
                continue
            }
            survey.reads += 1
            for record in records {
                guard let id = (record["ProfileIdentifier"] ?? record["PayloadIdentifier"]) as? String, !id.isEmpty else {
                    survey.gaps.insert("A profile record had no identifier.")
                    continue
                }
                guard seen.insert(id).inserted else { continue }
                let title = (record["ProfileDisplayName"] as? String) ?? id
                survey.observations.append(Observation(id, title, severity: .low,
                    explanation: "This configuration profile lets an administrator set options on the Mac.",
                    guidance: "Open System Settings → General → Device Management and check who supplied it."))
            }
        }
        return survey.finish()
    }

    static func extensions(_ host: Host) -> CollectionResult {
        var survey = Survey("extensions", "System and kernel extensions")
        let active = host.run("/usr/bin/systemextensionsctl", ["list"])
        let rows = lines(active.output)
        if active.code == 0, rows.contains(where: { $0.contains("extension(s)") || $0.contains("extension(s) matching") }) {
            survey.reads += 1
            for line in rows where line.contains("[") && line.contains("(") && !line.contains("bundleID") {
                let prefix = line.prefix { $0 != "(" }.split(whereSeparator: \.isWhitespace).filter { $0 != "*" }
                guard prefix.count >= 2, let id = prefix.last, id.contains(".") else {
                    survey.gaps.insert("A system-extension record could not be interpreted.")
                    continue
                }
                let team = String(prefix[prefix.count - 2])
                survey.observations.append(Observation("system:" + id, String(id), fields: ["team": team, "kind": "system"]))
            }
        } else { survey.gaps.insert("The system-extension list was unavailable.") }
        let kernels = host.run("/usr/bin/kmutil", ["showloaded", "--list-only"])
        if kernels.code == 0 {
            var recognizable = false
            for row in lines(kernels.output) {
                if row.contains("com.apple.") || row.lowercased().contains("bundle identifier") || row.hasPrefix("Index ") {
                    recognizable = true
                    continue
                }
                let ids = row.split(whereSeparator: \.isWhitespace).filter {
                    $0.range(of: #"^[a-zA-Z][\w-]+(\.[A-Za-z0-9_-]+)+$"#, options: .regularExpression) != nil
                }
                for id in ids {
                    recognizable = true
                    survey.observations.append(Observation("kernel:" + id, String(id), fields: ["kind": "kernel"],
                        severity: .low, explanation: "This third-party extension runs in the kernel.",
                        guidance: "Check the publisher against software you installed or your organization manages."))
                }
            }
            if recognizable { survey.reads += 1 } else { survey.gaps.insert("The kernel-extension format was unrecognized.") }
        } else { survey.gaps.insert("The loaded kernel extensions could not be read.") }
        return survey.finish()
    }

    static func processes(_ host: Host) -> CollectionResult {
        var survey = Survey("processes", "Running programs")
        let list = host.run("/bin/ps", ["-axo", "pid=,comm="])
        guard list.code == 0 else { survey.gaps.insert("The process list was unavailable."); return survey.finish() }
        var targets = Set<String>()
        for line in lines(list.output) {
            let record = line.split(maxSplits: 1, whereSeparator: \.isWhitespace)
            guard record.count == 2, Int(record[0]) != nil else {
                survey.gaps.insert("Some process records could not be interpreted.")
                continue
            }
            survey.reads += 1
            let target = record[1].trimmingCharacters(in: .whitespaces)
            // Kernel tasks and ps entries with a short display name have no inspectable executable path.
            guard target.hasPrefix("/"), targets.insert(target).inserted,
                  !["/System/", "/usr/lib/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/bin/", "/sbin/"]
                    .contains(where: target.hasPrefix) else { continue }
            let signing = host.signature(target)
            if signing.kind == "unknown" { survey.gaps.insert("Some running programs had no readable signing identity.") }
            var fields = ["target": target]
            if signing.kind != "unknown" { fields["signing"] = signing.kind }
            if let team = signing.team { fields["team"] = team }
            let review = temporary(target) || ["unsigned", "invalid", "adhoc"].contains(signing.kind)
            survey.observations.append(Observation(target, name(target), fields: fields, severity: review ? .low : .info,
                explanation: review ? "This running program uses a temporary location or lacks a verified publisher." : "",
                guidance: review ? "Look up the program in Activity Monitor and check which app started it." : ""))
        }
        if survey.reads == 0 { survey.gaps.insert("No recognizable process inventory was returned.") }
        return survey.finish()
    }

    static func sockets(_ host: Host) -> CollectionResult {
        var survey = Survey("sockets", "Programs using the network")
        if !host.isRoot { survey.detail = "The inventory covers sockets visible to your account." }
        for (state, description) in [("LISTEN", "Listening"), ("ESTABLISHED", "Connected")] {
            let list = host.run("/usr/sbin/lsof", ["-nP", "-a", "-iTCP", "-sTCP:" + state, "-Fpcn"])
            if list.code == 1, list.output.isEmpty {
                // lsof also exits 1 for inaccessible selections. With no data it cannot prove absence.
                survey.gaps.insert("No verifiable \(description.lowercased()) socket records were returned.")
                continue
            }
            if list.code != 0 {
                survey.gaps.insert("Some network sockets could not be read.")
                if list.output.isEmpty { continue }
            }
            var owner: String?
            var counts = [String: Int]()
            var endpoints = [String: Set<String>]()
            var valid = false
            for row in lines(list.output) {
                guard let marker = row.first else { continue }
                let value = String(row.dropFirst())
                switch marker {
                case "p":
                    owner = nil
                    valid = valid || Int(value) != nil
                case "c": owner = value
                case "n":
                    if let owner, !owner.isEmpty, !value.isEmpty {
                        counts[owner, default: 0] += 1
                        endpoints[owner, default: []].insert(value)
                    } else { survey.gaps.insert("A socket had no readable owner or endpoint.") }
                case "f": continue
                default: survey.gaps.insert("Some socket records could not be interpreted.")
                }
            }
            if valid { survey.reads += 1 } else { survey.gaps.insert("The socket inventory format was unrecognized.") }
            for owner in counts.keys.sorted() {
                survey.observations.append(Observation("\(state):\(owner)", owner,
                    fields: ["activity": description, "sockets": "\(counts[owner]!)",
                             "endpoints": (endpoints[owner] ?? []).sorted().joined(separator: ", ")]))
            }
        }
        return survey.finish()
    }

    private static func isAddress(_ input: String) -> Bool {
        let address = String(input.prefix { $0 != "%" })
        var ipv4 = in_addr(), ipv6 = in6_addr()
        return inet_pton(AF_INET, address, &ipv4) == 1 || inet_pton(AF_INET6, address, &ipv6) == 1
    }

    static func networkSettings(_ host: Host) -> CollectionResult {
        var survey = Survey("network-settings", "DNS, proxies and local name overrides")
        if let data = host.read("/etc/hosts"), let text = String(data: data, encoding: .utf8) {
            var custom = 0
            let defaults: [String: Set<String>] = [
                "127.0.0.1": ["localhost"], "::1": ["localhost", "ip6-localhost", "ip6-loopback"],
                "255.255.255.255": ["broadcasthost"], "fe80::1%lo0": ["localhost"]
            ]
            for row in lines(text) {
                let words = row.prefix { $0 != "#" }.split(whereSeparator: \.isWhitespace).map(String.init)
                guard !words.isEmpty else { continue }
                guard words.count >= 2, isAddress(words[0]) else {
                    survey.gaps.insert("An entry in the hosts file was malformed.")
                    continue
                }
                if words.dropFirst().contains(where: { !(defaults[words[0]] ?? []).contains($0.lowercased()) }) {
                    custom += 1
                }
            }
            survey.reads += 1
            if custom > 0 {
                survey.observations.append(Observation("hosts", "Custom local name overrides", fields: ["entries": "\(custom)"],
                    severity: .low, explanation: "These entries can direct named sites to a chosen address.",
                    guidance: "Check the added host entries with the person or app that manages your network."))
            }
        } else { survey.gaps.insert("The hosts file could not be read.") }
        let dns = host.run("/usr/sbin/scutil", ["--dns"])
        let dnsRows = lines(dns.output)
        if dns.code == 0, dnsRows.contains(where: { $0.hasPrefix("DNS configuration") || $0 == "No DNS configuration available" }) {
            survey.reads += 1
            var addresses = Set<String>()
            for row in dnsRows where row.hasPrefix("nameserver[") {
                let parts = row.split(separator: ":", maxSplits: 1)
                let address = parts.last?.trimmingCharacters(in: .whitespaces) ?? ""
                if parts.count == 2, isAddress(address) { addresses.insert(address) }
                else { survey.gaps.insert("A DNS server address could not be interpreted.") }
            }
            for address in addresses.sorted() {
                survey.observations.append(Observation("dns:" + address, "Configured DNS server", fields: ["address": address]))
            }
        } else { survey.gaps.insert("DNS configuration was unavailable.") }
        let proxies = host.run("/usr/sbin/scutil", ["--proxy"])
        let proxyRows = lines(proxies.output)
        if proxies.code == 0, proxyRows.first?.hasPrefix("<dictionary>") == true, proxyRows.last == "}" {
            survey.reads += 1
            for row in proxyRows {
                let parts = row.components(separatedBy: " : ")
                guard let first = parts.first, ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "FTPEnable",
                    "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"].contains(first) else { continue }
                guard parts.count == 2, ["0", "1"].contains(parts[1]) else {
                    survey.gaps.insert("A proxy setting had an unrecognized value."); continue
                }
                if parts[1] == "1" {
                    survey.observations.append(Observation("proxy:" + first, "Network proxy is enabled",
                        fields: ["setting": first], severity: .low,
                        explanation: "A proxy can direct network traffic through another service.",
                        guidance: "Review Proxies in System Settings → Network for your active connection."))
                }
            }
        } else { survey.gaps.insert("Proxy configuration was unavailable.") }
        return survey.finish()
    }

    static func browserExtensions(_ host: Host) -> CollectionResult {
        var survey = Survey("browser-extensions", "Browser extensions")
        let safari = host.home + "/Library/Safari/Extensions"
        for file in entries(safari, host, &survey) where file.hasSuffix(".safariextz") {
            survey.observations.append(Observation(safari + "/" + file, file, fields: ["browser": "Safari"]))
        }
        for kind in ["com.apple.Safari.web-extension", "com.apple.Safari.extension"] {
            let result = host.run("/usr/bin/pluginkit", ["-m", "-p", kind])
            guard result.code == 0 else { survey.gaps.insert("Registered Safari extensions could not be listed."); continue }
            survey.reads += 1
            for row in lines(result.output) {
                let parts = row.prefix { $0 != "(" }.split(whereSeparator: \.isWhitespace)
                guard let id = parts.last, id.contains(".") else { survey.gaps.insert("A Safari entry was unrecognized."); continue }
                survey.observations.append(Observation(kind + ":" + id, String(id), fields: ["browser": "Safari"]))
            }
        }
        let support = host.home + "/Library/Application Support/"
        for (browser, directory) in [("Chrome", "Google/Chrome"), ("Brave", "BraveSoftware/Brave-Browser"), ("Edge", "Microsoft Edge")] {
            let root = support + directory
            for profile in entries(root, host, &survey) where profile == "Default" || profile == "Guest Profile" || profile.hasPrefix("Profile ") {
                let folder = root + "/" + profile + "/Extensions"
                for id in entries(folder, host, &survey) where id.range(of: #"^[a-p]{32}$"#, options: .regularExpression) != nil {
                    let path = folder + "/" + id
                    let versions = entries(path, host, &survey).filter { $0.first?.isNumber == true }
                    guard let version = versions.max(by: { $0.compare($1, options: .numeric) == .orderedAscending }),
                          let bytes = host.read(path + "/" + version + "/manifest.json"),
                          let manifest = (try? JSONSerialization.jsonObject(with: bytes)) as? [String: Any],
                          let display = manifest["name"] as? String else {
                        survey.gaps.insert("A browser extension manifest could not be read or decoded.")
                        continue
                    }
                    let grants = (manifest["permissions"] as? [String] ?? []) + (manifest["host_permissions"] as? [String] ?? [])
                    let broad = grants.contains("<all_urls>") || grants.contains("*://*/*")
                    survey.observations.append(Observation(path, display, fields: ["browser": browser, "identifier": id, "version": version],
                        severity: broad ? .low : .info, explanation: broad ? "The manifest requests access to all websites." : "",
                        guidance: broad ? "Open this browser’s Extensions settings and review the extension’s site access." : ""))
                }
            }
        }
        return survey.finish()
    }

    private static func findFiles(_ roots: [String], args: [String], host: Host, survey: inout Survey) -> [String] {
        let present = roots.filter { path in
            if host.exists(path) { return true }
            if knownAbsent(path, host) { survey.reads += 1 } else { survey.gaps.insert("Some search locations were unavailable.") }
            return false
        }
        guard !present.isEmpty else { return [] }
        let result = host.run("/usr/bin/find", ["-x"] + present + args + ["-print0"])
        if result.code == 0 { survey.reads += 1 }
        else { survey.gaps.insert("The search could not finish in every location.") }
        var files = result.output.split(separator: "\0", omittingEmptySubsequences: true)
        if !result.output.isEmpty, result.output.last != "\0" {
            survey.gaps.insert("An incomplete file record was ignored.")
            if !files.isEmpty { files.removeLast() }
        }
        return files.compactMap { value in
            let file = String(value)
            guard present.contains(where: { file.hasPrefix($0 + "/") }) else {
                survey.gaps.insert("The file inventory contained an unexpected entry.")
                return nil
            }
            return file
        }.sorted()
    }

    static func privilegedFiles(_ host: Host, deep: Bool) -> CollectionResult {
        var survey = Survey("privileged-files", "Programs with special execution permissions")
        let roots = ["/Applications", "/Library", "/Users/Shared", host.home + "/Applications",
                     host.home + "/bin", "/usr/local/bin", "/private/tmp", "/private/var/tmp"]
        survey.detail = deep ? "Checked application, Library, shared, temporary and selected user program folders."
            : "Checked the first three levels of application, Library, shared, temporary and selected user program folders."
        let depth = deep ? [] : ["-maxdepth", "3"]
        for file in findFiles(roots, args: depth + ["-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")"],
                              host: host, survey: &survey) {
            let identity = host.signature(file)
            survey.observations.append(Observation(file, name(file), fields: ["target": file, "signing": identity.kind],
                severity: temporary(file) || identity.kind == "invalid" ? .high : .low,
                explanation: "Special permission bits can make this program run with another user’s or group’s privileges.",
                guidance: "Check which app installed this program and whether the publisher documents these permissions."))
        }
        return survey.finish()
    }

    static func recentFiles(_ host: Host) -> CollectionResult {
        var survey = Survey("recent-files", "Recently changed settings and startup files")
        let roots = launchRoots(host) + ["/private/etc", "/Library/PrivilegedHelperTools", host.home + "/Library/Preferences"]
        for path in findFiles(roots, args: ["-maxdepth", "2", "-type", "f", "-mtime", "-7"], host: host, survey: &survey) {
            guard !name(path).hasPrefix("com.apple."), !path.hasSuffix(".plist.lockfile") else { continue }
            survey.observations.append(Observation(path, name(path), fields: ["target": path, "window": "7 days"]))
        }
        return survey.finish()
    }

    static func shellStartup(_ host: Host) -> CollectionResult {
        var survey = Survey("shell-startup", "Shell startup files")
        let paths = [".zshrc", ".zprofile", ".bash_profile", ".bashrc", ".profile"].map { host.home + "/" + $0 }
            + ["/etc/zshrc", "/etc/profile"]
        let patterns = [
            (#"\b(curl|wget)\b[^|]*\|\s*(/bin/)?(ba|z)?sh\b"#, "A download is piped to a shell."),
            (#"\bbase64\b[^|]*\s-[dD]\b"#, "Startup code decodes data."),
            (#"/dev/tcp/"#, "Startup code references a network socket."),
            (#"\b(nc|ncat)\s+-[^\s]*[el]"#, "Startup code invokes a network listener or command."),
            (#"\bpython[0-9.]*\s+-c\s"#, "Python code is embedded in a startup line."),
            (#"\bosascript\s+-e\b.*(do shell|curl|https?:)"#, "Startup code invokes scripting automation.")
        ]
        for path in paths {
            if !host.exists(path), knownAbsent(path, host) { survey.reads += 1; continue }
            guard let data = host.read(path), let content = String(data: data, encoding: .utf8) else {
                survey.gaps.insert("A shell startup file could not be read as text.")
                continue
            }
            survey.reads += 1
            for (lineIndex, source) in content.components(separatedBy: .newlines).enumerated() {
                let line = source.trimmingCharacters(in: .whitespaces)
                guard !line.hasPrefix("#"), !line.isEmpty else { continue }
                guard let rule = patterns.first(where: { line.range(of: $0.0, options: .regularExpression) != nil }) else { continue }
                survey.observations.append(Observation("\(path):\(lineIndex + 1)", name(path),
                    fields: ["line": "\(lineIndex + 1)", "target": path], severity: .low, explanation: rule.1,
                    guidance: "Review the indicated line in your shell settings with the person who configured it."))
            }
        }
        return survey.finish()
    }

    static func indicators(_ host: Host, launch: CollectionResult) -> CollectionResult {
        var survey = Survey("path-indicators", "Known paths and unexpected startup names")
        let paths = [host.home + "/Library/._insu", "/tmp/agent.sh", host.home + "/.ss",
                     "/Library/Application Support/Bundlore", host.home + "/Library/LaunchAgents/com.apple.softwareupdate.plist",
                     "/private/tmp/Updater.app", host.home + "/Library/Application Support/.lock", "/usr/local/bin/xpcproxy"]
        for path in paths {
            if host.exists(path) {
                survey.reads += 1
                survey.observations.append(Observation(path, "Review a known path pattern", fields: ["target": path],
                    severity: .medium, explanation: "This path matches an indicator in MacHunt’s built-in list. Names alone can coincide.",
                    guidance: "Check the file’s origin and publisher before taking action.", confidence: .low))
            } else if knownAbsent(path, host) { survey.reads += 1 }
            else { survey.gaps.insert("Some indicator locations could not be checked.") }
        }
        if launch.status != .complete { survey.gaps.insert("Some startup names or publishers could not be checked.") }
        for item in launch.observations where name(item.id).lowercased().hasPrefix("com.apple.") {
            guard let identity = item.fields["signing"], identity != "apple" else { continue }
            survey.observations.append(Observation("publisher:" + item.id, "Apple-style startup name with a different signature",
                fields: ["target": item.fields["target"] ?? "", "signing": identity], severity: .medium,
                explanation: "The startup file uses the Apple naming convention while its program has a different signing identity.",
                guidance: "Look for the startup item in Login Items & Extensions and verify its publisher."))
        }
        return survey.finish()
    }
}
