import Foundation
import CryptoKit

extension ExtendedCollectors {
    struct LaunchInventory {
        var result = Record("launch-environment", "Startup environment settings")
        var items: [(String, [String: Any])] = []
    }

    static func launchTargets(_ host: Host) -> LaunchInventory {
        var inventory = LaunchInventory()
        let dirs = ["/Library/LaunchAgents", "/Library/LaunchDaemons", host.home + "/Library/LaunchAgents"]
        for dir in dirs {
            let entries = names(host, dir, &inventory.result).filter { $0.hasSuffix(".plist") }
            for name in bounded(entries, 256, &inventory.result) {
                let path = dir + "/" + name
                guard let dict = plist(host.read(path)) else {
                    inventory.result.missing("A startup property list was unreadable or malformed."); continue
                }
                inventory.items.append((path, dict))
            }
        }
        return inventory
    }

    static func environment(_ host: Host, items: LaunchInventory) -> CollectionResult {
        var result = items.result
        let legacy = host.home + "/.MacOSX/environment.plist"
        if host.exists(legacy) {
            if plist(host.read(legacy)) == nil { result.missing("The legacy environment file could not be interpreted.") }
            result.observations.append(Observation(legacy, "Legacy environment file", severity: .low,
                explanation: "A per-user environment file used by older macOS versions is present.",
                guidance: "Check with your administrator whether older software left this file behind."))
        } else if !ClassicCollectors.knownAbsent(legacy, host) {
            result.missing("The legacy environment file could not be checked.")
        }
        for (path, dict) in items.items {
            guard let value = dict["EnvironmentVariables"] else { continue }
            guard let variables = value as? [String: String] else {
                result.missing("A startup environment dictionary could not be interpreted."); continue
            }
            let keys = variables.keys.filter { $0.hasPrefix("DYLD_") }.sorted()
            guard !keys.isEmpty else { continue }
            result.observations.append(Observation(path, URL(fileURLWithPath: path).lastPathComponent,
                fields: ["variables": keys.joined(separator: ", ")], severity: .medium,
                explanation: "This startup item changes dynamic loader settings for its own process.",
                guidance: "Check which software installed the startup item and whether you expect that configuration.", confidence: .high))
        }
        return result.finish("Environment values are omitted because they may contain credentials.")
    }

    static func trust(_ host: Host) -> CollectionResult {
        var result = Record("trust-settings", "Custom certificate trust settings")
        for (domain, args) in [("user", ["dump-trust-settings"]), ("admin", ["dump-trust-settings", "-d"])] {
            let output = host.run("/usr/bin/security", args)
            if output.code == 1 && output.output.contains("No Trust Settings were found") { result.success(); continue }
            guard output.code == 0 else { result.missing("The \(domain) trust settings were unreadable."); continue }
            let lines = output.output.components(separatedBy: .newlines)
            guard let header = lines.first(where: { $0.trimmingCharacters(in: .whitespaces).hasPrefix("Number of trusted certs") }),
                  let expected = Int(header.split(separator: "=").last?.trimmingCharacters(in: .whitespaces) ?? "") else {
                result.missing("The \(domain) trust inventory format was unrecognized."); continue
            }
            var count = 0
            for line in lines {
                guard line.range(of: #"^\s*Cert \d+:"#, options: .regularExpression) != nil,
                      let colon = line.firstIndex(of: ":") else { continue }
                let name = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                guard !name.isEmpty else { continue }
                count += 1
                // A custom rule can also *deny* trust. A name alone establishes no interception.
                result.observations.append(Observation("\(domain)|\(name)|\(count)", name, fields: ["scope": domain], severity: .low,
                    explanation: "This certificate has a custom trust rule in the \(domain) domain.",
                    guidance: "Review its Trust settings in Keychain Access. Managed Macs often have organization certificates."))
            }
            if count != expected { result.missing("The \(domain) trust inventory was incomplete.") }
            result.success()
        }
        return result.finish()
    }

    static func logs(_ host: Host, deep: Bool) -> CollectionResult {
        var result = Record("unified-log", "Recent diagnostic log signals")
        guard deep else { return CollectionResult(result.module, result.title, status: .unavailable, note: "This optional check runs with --deep.") }
        let predicate = #"eventMessage CONTAINS "/tmp/" OR eventMessage CONTAINS "/var/tmp/" OR eventMessage CONTAINS "/Users/Shared/" OR process == "osascript""#
        let output = host.run("/usr/bin/log", ["show", "--style", "ndjson", "--last", "12h", "--predicate", predicate])
        guard output.code == 0 else { result.missing("The 12-hour log query was unavailable or exceeded its limit."); return result.finish() }
        result.success()
        var signals: [String: Int] = [:]
        for line in output.output.split(whereSeparator: \.isNewline) {
            guard let row = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any] else {
                result.missing("A log record could not be interpreted."); continue
            }
            if row["finished"] != nil { continue }
            guard let message = row["eventMessage"] as? String else { result.missing("A log record had no message."); continue }
            let process = (row["processImagePath"] as? String).map { URL(fileURLWithPath: $0).lastPathComponent } ?? ""
            if ["log", "machunt"].contains(process) || message.contains("--predicate") { continue }
            if process == "osascript" && message.localizedCaseInsensitiveContains("do shell") {
                signals["Automation mentioning shell execution", default: 0] += 1
            } else if ["/tmp/", "/var/tmp/", "/Users/Shared/"].contains(where: { message.contains($0) }) {
                signals["Activity mentioning temporary or shared storage", default: 0] += 1
            }
        }
        for (signal, count) in signals {
            result.observations.append(Observation(signal, signal, fields: ["count": "\(count)"], severity: .info,
                explanation: "These diagnostic messages can come from ordinary app activity. A path in a message does not establish that a program ran.",
                guidance: "Compare the time window with software installations or activity you recognize.", confidence: .low))
        }
        return result.finish("Summarizes visible log messages without exporting their contents.")
    }

    static func localTarget(_ path: String) -> Bool {
        guard path.hasPrefix("/"), !path.hasPrefix("//"), !(path as NSString).pathComponents.contains("..") else { return false }
        return !["/Network/", "/Volumes/", "/net/", "/automount/"].contains { path.hasPrefix($0) }
    }

    static let helperDirectory = "/Library/PrivilegedHelperTools"

    static func receipts(_ host: Host, items: LaunchInventory) -> CollectionResult {
        var result = Record("receipts", "Software installer receipts")
        result.gaps = items.result.gaps
        var targets: Set<String> = []
        for (_, dict) in items.items {
            guard let path = (dict["Program"] as? String) ?? (dict["ProgramArguments"] as? [String])?.first,
                  localTarget(path) else { result.missing("A startup target had no verifiable absolute local path."); continue }
            targets.insert(path)
        }
        let helperNames = names(host, helperDirectory, &result)
        for name in helperNames { targets.insert(helperDirectory + "/" + name) }
        for path in bounded(targets.sorted(), 192, &result) {
            let reply = host.run("/usr/sbin/pkgutil", ["--file-info-plist", path])
            guard reply.code == 0, let response = plist(Data(reply.output.utf8)),
                  response["path"] as? String == path,
                  let claims = response["path-info"] as? [[String: Any]] else {
                result.missing("An installer receipt lookup could not be completed."); continue
            }
            let identifiers = Set(claims.compactMap { $0["pkgid"] as? String }.filter { !$0.isEmpty })
            if claims.contains(where: { ($0["pkgid"] as? String)?.isEmpty != false }) {
                result.missing("A package receipt had no package identifier."); continue
            }
            result.success()
            var fields = ["target": path, "receiptStatus": identifiers.isEmpty ? "unclaimed" : "claimed"]
            if !identifiers.isEmpty { fields["receipt"] = identifiers.sorted().joined(separator: ", ") }
            result.observations.append(Observation(path, URL(fileURLWithPath: path).lastPathComponent, fields: fields,
                explanation: identifiers.isEmpty ? "No installer package claimed this path. Many apps are copied directly or update themselves." : "A local installer receipt claims this path. The file may have changed after installation.",
                guidance: "Compare the package name with the startup item or helper that uses this file.", confidence: .high))
        }
        return result.finish("Looks up the current targets of startup items and installed privileged helpers.")
    }

    static func helpers(_ host: Host) -> CollectionResult {
        var result = Record("privileged-helpers", "Privileged background helpers")
        let entries = names(host, helperDirectory, &result)
        for name in bounded(entries, 128, &result) {
            let path = helperDirectory + "/" + name
            let stat = host.run("/usr/bin/stat", ["-f", "%u %Lp %HT", path])
            let info = stat.output.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ", maxSplits: 2)
            guard stat.code == 0, info.count == 3, let uid = UInt32(info[0]), let mode = UInt16(info[1], radix: 8) else {
                result.missing("A helper’s owner or file mode could not be verified."); continue
            }
            guard info[2] == "Regular File" else {
                result.missing("A helper entry was not a regular file."); continue
            }
            let signed = host.signature(path)
            var fields = ["target": path, "ownerUID": "\(uid)", "mode": String(mode, radix: 8), "signing": signed.kind]
            fields["team"] = signed.team
            fields["identifier"] = signed.identifier
            if signed.kind == "unknown" { result.missing("A helper’s signing identity could not be verified.") }
            let unexpectedOwner = uid != 0 || mode & 0o002 != 0
            let invalid = signed.kind == "invalid"
            result.observations.append(Observation(path, name, fields: fields, severity: unexpectedOwner || invalid ? .high : .info,
                explanation: unexpectedOwner ? "This privileged helper is owned by a non-root account or writable by everyone." :
                    (invalid ? "The helper’s signature did not verify." : "This file is installed in the system’s privileged-helper directory."),
                guidance: "Check the helper’s publisher against the app you installed. Ask your administrator about unfamiliar items.", confidence: .high))
        }
        return result.finish()
    }

    static func entitlements(_ host: Host) -> CollectionResult {
        var result = Record("entitlements", "Capabilities declared by installed apps")
        for dir in ["/Applications", host.home + "/Applications"] {
            let apps = names(host, dir, &result).filter { $0.hasSuffix(".app") }
            for app in bounded(apps, 128, &result) {
                let path = dir + "/" + app
                let claims = host.run("/usr/bin/codesign", ["-d", "--entitlements", "-", "--xml", path])
                guard claims.code == 0 else { result.missing("Some apps had no readable signed entitlement record."); continue }
                var keys: [String] = []
                if !claims.output.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    guard let dict = plist(Data(claims.output.utf8)) else { result.missing("An entitlement record could not be interpreted."); continue }
                    // A false entitlement explicitly switches a capability off.
                    keys = dict.keys.filter { key in
                        if let number = dict[key] as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() { return number.boolValue }
                        return true
                    }.sorted()
                }
                result.observations.append(Observation(path, app, fields: ["target": path, "capabilities": keys.joined(separator: ", ")],
                    explanation: "The app declares these capabilities. macOS privacy grants are checked separately.",
                    guidance: "Compare changes with the app’s release notes and review its grants in Privacy & Security.", confidence: .high))
            }
        }
        return result.finish("Reads entitlement keys on apps directly in the user and system Applications folders. Values such as group identifiers are omitted.")
    }

    static func nativeHosts(_ host: Host) -> CollectionResult {
        var result = Record("native-hosts", "Browser connections to local programs")
        let locations = [("Chrome", "Google/Chrome/NativeMessagingHosts"), ("Chromium", "Chromium/NativeMessagingHosts"),
                         ("Edge", "Microsoft Edge/NativeMessagingHosts"), ("Brave", "BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                         ("Firefox", "Mozilla/NativeMessagingHosts")]
        for (browser, relative) in locations {
            for base in ["/Library/Application Support/", host.home + "/Library/Application Support/"] {
                let dir = base + relative
                let files = names(host, dir, &result).filter { $0.hasSuffix(".json") }
                for name in bounded(files, 64, &result) {
                    let path = dir + "/" + name
                    guard let data = host.read(path), let manifest = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                          let id = manifest["name"] as? String, !id.isEmpty, let target = manifest["path"] as? String,
                          localTarget(target), manifest["type"] as? String == "stdio",
                          let allowed = manifest[browser == "Firefox" ? "allowed_extensions" : "allowed_origins"] as? [String],
                          allowed.allSatisfy({ !$0.isEmpty && $0.rangeOfCharacter(from: .controlCharacters) == nil }) else {
                        result.missing("A browser connection manifest was unreadable or malformed."); continue
                    }
                    let signed = host.signature(target)
                    let members = Set(allowed).sorted()
                    // Length prefixes keep member boundaries unambiguous. Publishing a digest
                    // preserves same-count change detection without retaining extension IDs.
                    let canonical = members.map { "\($0.utf8.count):\($0)" }.joined()
                    let digest = SHA256.hash(data: Data(canonical.utf8)).map { String(format: "%02x", $0) }.joined()
                    var fields = ["browser": browser, "host": id, "target": target, "signing": signed.kind,
                                  "extensions": "\(members.count)", "origins": digest]
                    fields["team"] = signed.team
                    if signed.kind == "unknown" { result.missing("A browser host target’s signature could not be assessed.") }
                    result.observations.append(Observation(path, id, fields: fields, severity: signed.kind == "invalid" ? .medium : .info,
                        explanation: "\(browser) has a registration allowing \(members.count) extension(s) to communicate with a local program.",
                        guidance: "Check the named software and installed extensions in \(browser)’s settings.", confidence: .high))
                }
            }
        }
        return result.finish()
    }
}
