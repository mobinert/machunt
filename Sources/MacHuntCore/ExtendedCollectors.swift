import Foundation

public enum ExtendedCollectors {
    public static func collect(_ host: Host, deep: Bool) -> [CollectionResult] {
        let launchItems = launchTargets(host)
        return [
            privacy(host), downloads(host),
            CollectionResult("baseline", "Changes since your last accepted scan"),
            accounts(host), ssh(host), neighbors(host), xprotect(host), environment(host, items: launchItems),
            trust(host), logs(host, deep: deep), receipts(host, items: launchItems),
            helpers(host), entitlements(host), nativeHosts(host)
        ]
    }

    struct Record {
        let module: String
        let title: String
        var observations: [Observation] = []
        var inspected = 0
        var gaps: Set<String> = []
        init(_ module: String, _ title: String) { self.module = module; self.title = title }
        mutating func missing(_ note: String) { gaps.insert(note) }
        mutating func success() { inspected += 1 }
        func finish(_ note: String = "") -> CollectionResult {
            let coverage: Coverage = gaps.isEmpty ? .complete : (inspected > 0 ? .partial : .unavailable)
            return CollectionResult(module, title, status: coverage, observations: observations.sorted { $0.id < $1.id },
                                    note: ([note] + gaps.sorted()).filter { !$0.isEmpty }.joined(separator: " "))
        }
    }

    static func plist(_ data: Data?) -> [String: Any]? {
        guard let data else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any]
    }

    static func jsonRows(_ reply: CommandResult) -> [[String: Any]]? {
        guard reply.code == 0 else { return nil }
        if reply.output.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return [] }
        return (try? JSONSerialization.jsonObject(with: Data(reply.output.utf8))) as? [[String: Any]]
    }

    // A missing optional directory means nothing is installed there; a directory
    // that exists but cannot be listed gives us no evidence about its contents.
    static func names(_ host: Host, _ dir: String, _ result: inout Record) -> [String] {
        if let names = host.list(dir) {
            result.success()
            return names.filter { !$0.isEmpty && !$0.contains("/") && $0 != "." && $0 != ".." }.sorted()
        }
        if !host.exists(dir), ClassicCollectors.knownAbsent(dir, host) { result.success() }
        else { result.missing("One or more inventory directories could not be read.") }
        return []
    }
    static func bounded(_ paths: [String], _ maximum: Int, _ result: inout Record) -> [String] {
        if paths.count > maximum { result.missing("The inventory limit was reached.") }
        return Array(paths.prefix(maximum))
    }

    static func privacy(_ host: Host) -> CollectionResult {
        var result = Record("privacy-grants", "Apps with privacy permissions")
        let db = "/Library/Application Support/com.apple.TCC/TCC.db"
        var sources = [("user", host.home + db)]
        if host.isRoot { sources.append(("system", db)) }
        else { result.missing("System-wide grants were outside this user scan.") }
        let permissions = ["kTCCServiceCamera": "Camera", "kTCCServiceMicrophone": "Microphone",
                           "kTCCServiceScreenCapture": "Screen Recording", "kTCCServiceSystemPolicyAllFiles": "Full Disk Access",
                           "kTCCServiceAccessibility": "Accessibility", "kTCCServiceListenEvent": "Input Monitoring",
                           "kTCCServiceAppleEvents": "Automation"]
        let query = "SELECT DISTINCT service, client, auth_value FROM access WHERE auth_value IN (2,3)"
        for (scope, path) in sources {
            var url = URLComponents()
            url.scheme = "file"; url.path = path; url.queryItems = [URLQueryItem(name: "immutable", value: "1")]
            guard let uri = url.string,
                  let rows = jsonRows(host.run("/usr/bin/sqlite3", ["-batch", "-readonly", "-init", "/dev/null", "-json", uri, query])) else {
                result.missing("The \(scope) privacy database could not be read."); continue
            }
            result.success()
            for row in rows {
                guard let service = row["service"] as? String, let client = row["client"] as? String, !client.isEmpty,
                      let value = row["auth_value"] as? Int, [2, 3].contains(value) else {
                    result.missing("A privacy record could not be interpreted."); continue
                }
                guard let label = permissions[service] else { continue }
                let fields = ["scope": scope, "client": client, "service": label, "access": value == 3 ? "limited" : "allowed"]
                result.observations.append(Observation("\(scope)|\(service)|\(client)", "\(label) access", fields: fields,
                    explanation: "macOS recorded a privacy decision for this app.",
                    guidance: "Open System Settings → Privacy & Security → \(label) and review the listed apps.", confidence: .high))
            }
        }
        return result.finish("Reads recorded decisions from the on-disk database. Recent changes may appear first in System Settings.")
    }

    static func downloads(_ host: Host) -> CollectionResult {
        var result = Record("downloads", "Recently downloaded software")
        let types = ["public.executable", "public.script", "com.apple.application-bundle", "com.apple.disk-image",
                     "com.apple.installer-package-archive", "com.apple.installer-meta-package"]
        let typeQuery = types.map { "kMDItemContentTypeTree == '\($0)'" }.joined(separator: " || ")
        let query = "kMDItemDownloadedDate >= $time.today(-14) && (\(typeQuery))"
        for folder in ["Downloads", "Desktop"] {
            let dir = host.home + "/" + folder
            // Spotlight returns indexed metadata without opening any downloaded files.
            let found = host.run("/usr/bin/mdfind", ["-0", "-onlyin", dir, query])
            guard found.code == 0 else { result.missing("Spotlight could not query \(folder)."); continue }
            result.success()
            let paths = found.output.split(separator: "\0").map(String.init).sorted()
            for path in bounded(paths, 128, &result) {
                guard !path.contains("\n"), path.hasPrefix(dir + "/") else {
                    result.missing("Spotlight returned an unexpected record."); continue
                }
                result.observations.append(Observation(path, URL(fileURLWithPath: path).lastPathComponent,
                    fields: ["target": path, "folder": folder],
                    explanation: "Spotlight recorded a software download in the last 14 days.",
                    guidance: "In Finder, review the file’s name and where you obtained it."))
            }
        }
        return result.finish("Includes downloaded software visible in the Spotlight index; private browsing and unindexed locations may leave no record.")
    }

    static func accounts(_ host: Host) -> CollectionResult {
        var result = Record("accounts", "Login accounts and administrator access")
        let tool = "/usr/bin/dscl"
        let group = host.run(tool, ["-plist", ".", "-read", "/Groups/admin", "GroupMembership"])
        let members = plist(Data(group.output.utf8))?["dsAttrTypeStandard:GroupMembership"] as? [String]
        if group.code != 0 || members == nil { result.missing("Administrator membership could not be verified.") }
        else { result.success() }
        let users = host.run(tool, [".", "-list", "/Users", "UniqueID"])
        if users.code == 0 && !users.output.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            result.success()
            for line in users.output.split(whereSeparator: \.isNewline) {
                let row = line.split(whereSeparator: \.isWhitespace)
                guard row.count == 2, let uid = Int(row[1]), !row[0].contains("/") else {
                    result.missing("An account record could not be interpreted."); continue
                }
                guard uid >= 500 else { continue }
                let name = String(row[0])
                let detail = host.run(tool, ["-plist", ".", "-read", "/Users/" + name, "UserShell", "IsHidden"])
                let attrs = plist(Data(detail.output.utf8))
                let shell = (attrs?["dsAttrTypeStandard:UserShell"] as? [String])?.first
                let hidden = (attrs?["dsAttrTypeNative:IsHidden"] as? [String])?.first ?? (attrs?["dsAttrTypeStandard:IsHidden"] as? [String])?.first
                if detail.code != 0 || shell == nil { result.missing("An account’s login settings could not be verified.") }
                let hiddenLogin = detail.code == 0 && hidden == "1" && shell.map { !["/usr/bin/false", "/bin/false", "/sbin/nologin"].contains($0) } == true
                var fields = ["uid": String(uid)]
                if let members, group.code == 0 { fields["admin"] = members.contains(name) ? "yes" : "no" }
                result.observations.append(Observation("user:" + name, name, fields: fields, severity: hiddenLogin ? .medium : .info,
                    explanation: hiddenLogin ? "This hidden account has a login shell. Management software can also create one." : "This account has a local login-range user ID.",
                    guidance: "Check Users & Groups in System Settings. On a managed Mac ask your administrator about unfamiliar accounts."))
            }
        } else { result.missing("The local account directory could not be read.") }
        if host.isRoot {
            let dir = "/etc/sudoers.d"
            for name in names(host, dir, &result) where !name.hasPrefix(".") && name != "README" && !name.contains(".") && !name.hasSuffix("~") {
                let path = dir + "/" + name
                guard let data = host.read(path), let rules = String(data: data, encoding: .utf8) else {
                    result.missing("A sudo configuration file could not be read."); continue
                }
                let passwordless = rules.split(whereSeparator: \.isNewline).contains {
                    let content = $0.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
                    return content.range(of: #"\bNOPASSWD\s*:"#, options: .regularExpression) != nil
                }
                result.observations.append(Observation(path, name, fields: ["passwordlessRule": passwordless ? "present" : "absent"],
                    severity: passwordless ? .medium : .info, explanation: passwordless ? "This administrator policy contains a password exemption." : "A local administrator policy was observed.",
                    guidance: "Confirm with the Mac’s administrator why this policy is installed."))
            }
        } else { result.missing("System sudo policies were outside this user scan.") }
        return result.finish()
    }

    static func ssh(_ host: Host) -> CollectionResult {
        var result = Record("ssh-trust", "Keys allowed to sign in remotely")
        let homes = host.isRoot ? Array(Set([host.home, "/var/root"])).sorted() : [host.home]
        for home in homes {
            let dir = home + "/.ssh"
            guard names(host, dir, &result).contains("authorized_keys") else { continue }
            let path = dir + "/authorized_keys"
            guard let data = host.read(path), let lines = String(data: data, encoding: .utf8) else {
                result.missing("The SSH authorization file could not be read."); continue
            }
            var keys = 0
            for line in lines.components(separatedBy: .newlines) {
                let content = line.trimmingCharacters(in: .whitespaces)
                guard !content.isEmpty, !content.hasPrefix("#") else { continue }
                let tokens = content.split(whereSeparator: \.isWhitespace)
                let parsed = tokens.indices.contains { index in
                    let type = tokens[index]
                    guard type.hasPrefix("ssh-") || type.hasPrefix("ecdsa-") || type.hasPrefix("sk-"),
                          index + 1 < tokens.count, let blob = Data(base64Encoded: String(tokens[index + 1])),
                          blob.count >= 4 else { return false }
                    let size = blob.prefix(4).reduce(0) { $0 * 256 + Int($1) }
                    return size == type.utf8.count && blob.count > 4 + size && blob.dropFirst(4).prefix(size).elementsEqual(type.utf8)
                }
                if parsed { keys += 1 } else { result.missing("An SSH entry could not be interpreted.") }
            }
            if keys > 0 {
                result.observations.append(Observation(path, "Authorized sign-in keys", fields: ["count": "\(keys)"], severity: .low,
                    explanation: "\(keys) public key(s) are listed for remote login. They apply when SSH login is enabled.",
                    guidance: "Review the keys with the person who administers Remote Login.", confidence: .high))
            }
        }
        return result.finish("The scan records counts only. It never includes key material or comments.")
    }

    static func neighbors(_ host: Host) -> CollectionResult {
        var result = Record("network-neighbors", "Local network neighbors")
        let route = host.run("/sbin/route", ["-n", "get", "default"])
        let routeRows = route.output.components(separatedBy: .newlines).map { $0.split(whereSeparator: \.isWhitespace) }
        let adapter = routeRows.first { $0.count == 2 && $0[0] == "interface:" }.map { String($0[1]) }
        let gateway = routeRows.first { $0.count == 2 && $0[0] == "gateway:" }.map { String($0[1]) }
        if route.code == 0, gateway != nil || adapter != nil {
            result.success()
            var fields = [String:String]()
            fields["address"] = gateway
            fields["interface"] = adapter
            result.observations.append(Observation("gateway", "Default network route", fields: fields))
            if let adapter, adapter.range(of: #"^en[0-9]+$"#, options: .regularExpression) != nil {
                let reply = host.run("/usr/sbin/ipconfig", ["getsummary", adapter])
                if reply.code == 0, let row = reply.output.components(separatedBy: .newlines).first(where: {
                    $0.trimmingCharacters(in: .whitespaces).hasPrefix("SSID : ")
                }), let colon = row.firstIndex(of: ":") {
                    let ssid = String(row[row.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                    if !ssid.isEmpty && ssid != "<redacted>" {
                        result.observations.append(Observation("wifi", "Wi-Fi network for the default route", fields: ["network": ssid]))
                    }
                }
            }
        } else { result.missing("A default IPv4 route could not be verified.") }
        let arp = host.run("/usr/sbin/arp", ["-an"])
        guard arp.code == 0 else { result.missing("The IPv4 neighbor table could not be read."); return result.finish() }
        result.success()
        var associations: [String: Set<String>] = [:]
        for line in arp.output.split(whereSeparator: \.isNewline) {
            let words = line.split(whereSeparator: \.isWhitespace)
            guard let at = words.firstIndex(of: "at"), at > 0, at + 3 < words.count, words[at + 2] == "on" else { result.missing("A neighbor entry could not be interpreted."); continue }
            let mac = words[at + 1].lowercased()
            if mac == "(incomplete)" { continue }
            guard mac.range(of: #"^([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}$"#, options: .regularExpression) != nil else {
                result.missing("A neighbor address could not be interpreted."); continue
            }
            let first = mac.split(separator: ":").first.flatMap { UInt8($0, radix: 16) } ?? 1
            guard first & 1 == 0 else { continue } // Ignore multicast and broadcast mappings.
            associations["\(words[at + 3])|\(mac)", default: []].insert(String(words[at - 1]))
        }
        for (address, peers) in associations where peers.count > 1 {
            result.observations.append(Observation(address, "Several local addresses share one interface", fields: ["count": "\(peers.count)"], severity: .low,
                explanation: "One interface advertises multiple IPv4 addresses. Routers and virtual machines often do this.",
                guidance: "Check the router’s device list if this network is unfamiliar.", confidence: .low))
        }
        return result.finish("Uses the existing route and ARP tables without sending probes.")
    }

    static func xprotect(_ host: Host) -> CollectionResult {
        var result = Record("xprotect", "Apple security updates")
        let system = "/System/Library/CoreServices/"
        let base = "/Library/Apple" + system
        let bundles = [("signatures", [base + "XProtect.bundle", system + "XProtect.bundle"]),
                       ("remediator", [base + "XProtect.app"])]
        for (component, paths) in bundles {
            guard let path = paths.map({ $0 + "/Contents/Info.plist" }).first(where: host.exists),
                  let props = plist(host.read(path)),
                  let version = (props["CFBundleShortVersionString"] ?? props["CFBundleVersion"]) as? String, !version.isEmpty else {
                result.missing("The \(component) version could not be read."); continue
            }
            result.success()
            result.observations.append(Observation(component, "XProtect " + component, fields: ["version": version], confidence: .high))
        }
        for key in ["ConfigDataInstall", "CriticalUpdateInstall"] {
            let value = host.run("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.SoftwareUpdate", key])
            guard value.code == 0, let flag = Int(value.output.trimmingCharacters(in: .whitespacesAndNewlines)), (0...1).contains(flag) else {
                result.missing("An automatic update preference is unset or unreadable."); continue
            }
            result.success()
            result.observations.append(Observation(key, key, fields: ["configured": flag == 1 ? "on" : "off"], severity: flag == 0 ? .medium : .info,
                explanation: flag == 0 ? "A local preference turns off automatic installation of this update category." : "The local update preference is enabled.",
                guidance: "Review automatic updates in System Settings → General → Software Update.", confidence: .high))
        }
        return result.finish("Versions are read locally. No online freshness check is performed.")
    }
}
