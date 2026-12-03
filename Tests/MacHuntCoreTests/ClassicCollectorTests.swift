import Foundation
import Security
import XCTest
@testable import MacHuntCore

/// Inert command transcripts and property lists. None of these fixtures touch a Mac's settings.
final class ClassicCollectorTests: XCTestCase {
    private let home = "/Users/example"
    private let file = "/Library/LaunchAgents/org.example.helper.plist"
    private let target = "/Applications/Example Helper.app/Contents/MacOS/Helper"

    private func encoded(_ values: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: values, format: .xml, options: 0)
    }

    private func emptyDirectories() -> MacHuntCore.Host {
        MacHuntCore.Host(list: { _ in [] })
    }

    private func alerts(_ result: CollectionResult) -> [Observation] {
        result.observations.filter { $0.severity != .info }
    }

    func testAllOriginalModuleIDsAreUniqueAndStable() {
        let modules = ClassicCollectors.collect(MacHuntCore.Host(), deep: false)
        XCTAssertEqual(modules.map(\.module), ["posture", "launch-items", "background-items", "schedules", "profiles",
            "extensions", "processes", "sockets", "network-settings", "browser-extensions", "privileged-files",
            "recent-files", "shell-startup", "path-indicators"])
        XCTAssertTrue(modules.allSatisfy { $0.status == .unavailable })
        XCTAssertTrue(modules.allSatisfy { alerts($0).isEmpty })
    }

    func testSecuritySettingsOnlyFlagExplicitStates() {
        let expected = ["csrutil": "System Integrity Protection status: enabled.", "fdesetup": "FileVault is On.",
                        "socketfilterfw": "Firewall is enabled. (State = 1)", "spctl": "assessments enabled",
                        "systemsetup": "Remote Login: Off", "launchctl": "PID\tStatus\tLabel"]
        func host(_ value: String, _ status: Int32 = 0) -> MacHuntCore.Host {
            MacHuntCore.Host(run: { cmd, _ in
                let key = (cmd as NSString).lastPathComponent
                return CommandResult(key == "csrutil" ? status : 0, key == "csrutil" ? value : expected[key]!)
            })
        }
        let normal = ClassicCollectors.posture(host(expected["csrutil"]!))
        XCTAssertEqual(normal.status, .complete)
        XCTAssertTrue(alerts(normal).isEmpty)
        let noteworthy = ClassicCollectors.posture(host("System Integrity Protection status: disabled."))
        XCTAssertEqual(alerts(noteworthy).map(\.id), ["sip"])
        for unavailable in [host("unknown", 1), host("unrecognized status")] {
            let result = ClassicCollectors.posture(unavailable)
            XCTAssertEqual(result.status, .partial)
            XCTAssertFalse(result.observations.contains { $0.id == "sip" })
        }
    }

    func testLaunchItemPreservesStableSourceAndVerifiedPublisher() throws {
        let data = try encoded(["Label": "Example Helper", "ProgramArguments": [target, "flag"]])
        var host = emptyDirectories()
        host.list = { $0 == "/Library/LaunchAgents" ? ["org.example.helper.plist"] : [] }
        host.read = { _ in data }
        host.signature = { _ in SigningInfo("developerID", team: "VENDOR", identifier: "org.example.helper") }
        host.sha256 = { _ in String(repeating: "a", count: 64) }
        let normal = ClassicCollectors.launchItems(host)
        XCTAssertEqual(normal.status, .complete)
        let item = try XCTUnwrap(normal.observations.first)
        XCTAssertEqual(item.id, file)
        XCTAssertEqual(item.fields["target"], target)
        XCTAssertEqual(item.fields["team"], "VENDOR")
        XCTAssertEqual(item.fields["hash"]?.count, 64)
        XCTAssertEqual(item.severity, .info)
        XCTAssertEqual(item.fields["notarization"], "Unconfirmed offline")
        host.signature = { _ in SigningInfo("developerID", team: "VENDOR", notarizedOffline: true) }
        XCTAssertEqual(ClassicCollectors.launchItems(host).observations.first?.fields["notarization"], "Verified locally")

        host.signature = { _ in SigningInfo("unsigned") }
        XCTAssertEqual(alerts(ClassicCollectors.launchItems(host)).first?.id, file)
        host.read = { _ in nil }
        XCTAssertEqual(ClassicCollectors.launchItems(host).status, .partial)
        host.read = { _ in Data("bad".utf8) }
        let malformed = ClassicCollectors.launchItems(host)
        XCTAssertEqual(malformed.status, .partial)
        XCTAssertTrue(malformed.observations.isEmpty)
    }

    /// Exercise the real Security.framework path when a Developer ID app is already installed.
    /// Inspect certificate subjects independently so an Apple root cannot turn a vendor into Apple.
    func testRealDeveloperIDChainIsDistinctFromAppleSoftware() throws {
        let host = Host.live()
        XCTAssertEqual(host.signature("/usr/bin/true").kind, "apple")
        let apps = try FileManager.default.contentsOfDirectory(at: URL(fileURLWithPath: "/Applications"),
                                                              includingPropertiesForKeys: nil)
        for app in apps where app.pathExtension == "app" {
            guard let executable = Bundle(url: app)?.executableURL else { continue }
            var code: SecStaticCode?
            guard SecStaticCodeCreateWithPath(executable as CFURL, [], &code) == errSecSuccess, let code else { continue }
            var info: CFDictionary?
            guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
                  let dictionary = info as? [String: Any],
                  let chain = dictionary[kSecCodeInfoCertificates as String] as? [SecCertificate],
                  let leaf = chain.first, let anchor = chain.last,
                  let publisher = SecCertificateCopySubjectSummary(leaf) as String?,
                  let root = SecCertificateCopySubjectSummary(anchor) as String?,
                  publisher.hasPrefix("Developer ID Application:"), root.contains("Apple Root"),
                  SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: 1 << 29), nil) == errSecSuccess else { continue }
            let result = host.signature(executable.path)
            XCTAssertEqual(result.kind, "developerID")
            XCTAssertNotNil(result.team)
            return
        }
        throw XCTSkip("No installed app has an independently verifiable Developer ID signature.")
    }

    func testBackgroundRegistryHandlesEmptyInventoryDuplicateRecordsAndChangedDisposition() {
        func registry(_ body: String, code: Int32 = 0) -> CollectionResult {
            ClassicCollectors.backgroundItems(MacHuntCore.Host(isRoot: true, run: { _,_ in CommandResult(code, body) }))
        }
        XCTAssertEqual(registry("Records for UID 501").status, .complete)
        let rows = "Records for UID 501\n#1:\nUUID: fixture-1\n Name: Coffee\nDisposition: [enabled, allowed]\n"
        let one = registry(rows + rows)
        XCTAssertEqual(one.observations.count, 1)
        XCTAssertEqual(one.observations.first?.fields["Disposition"], "[enabled, allowed]")
        let changed = registry(rows.replacingOccurrences(of: "enabled, allowed", with: "disabled"))
        XCTAssertEqual(changed.observations.first?.id, one.observations.first?.id)
        XCTAssertNotEqual(changed.observations.first?.fields, one.observations.first?.fields)
        XCTAssertEqual(registry("denied", code: 1).status, .unavailable)
        XCTAssertEqual(registry("unexpected text").status, .unavailable)
    }

    func testUserBackgroundCheckDoesNotRequestInteractiveAuthorization() {
        let base = "/Applications/Example.app/Contents/Library/LoginItems"
        let host = MacHuntCore.Host(run: { _,_ in
            XCTFail("User scans should not invoke the registry authorization helper")
            return CommandResult(1, "")
        }, list: {
            switch $0 {
            case "/Applications": return ["Example.app"]
            case base: return ["Helper.app"]
            default: return []
            }
        })
        let result = ClassicCollectors.backgroundItems(host)
        XCTAssertEqual(result.status, .partial)
        XCTAssertEqual(result.observations.first?.id, base + "/Helper.app")
        XCTAssertEqual(result.observations.first?.fields["registration"], "Unverified")
    }

    func testSchedulesReportCountsButNeverExposeCommandBodies() {
        var host = emptyDirectories()
        host.run = { _,_ in CommandResult(1, "no crontab for example") }
        XCTAssertTrue(ClassicCollectors.schedules(host).observations.isEmpty)
        host.run = { _,_ in CommandResult(0, "# comment\nPATH=/bin\n@daily echo PRIVATE-FIXTURE") }
        let present = ClassicCollectors.schedules(host)
        XCTAssertEqual(alerts(present).first?.fields["count"], "1")
        XCTAssertFalse(String(describing: present).contains("PRIVATE-FIXTURE"))
        host.run = { _,_ in CommandResult(1, "Access denied") }
        XCTAssertEqual(ClassicCollectors.schedules(host).status, .partial)
        host.run = { _,_ in CommandResult(0, "bad row") }
        XCTAssertEqual(ClassicCollectors.schedules(host).status, .partial)
    }

    func testProfileCollectorExposesNamesAndOnlyMetadata() throws {
        func profiles(_ text: String, code: Int32 = 0) -> CollectionResult {
            ClassicCollectors.profiles(MacHuntCore.Host(run: { _,_ in CommandResult(code, text) }))
        }
        XCTAssertEqual(profiles("There are no configuration profiles installed").status, .complete)
        let body = try encoded(["_computerlevel": [["ProfileIdentifier": "org.example.managed",
            "ProfileDisplayName": "Office policy", "SecretFixture": "DO-NOT-SHOW"]]])
        let profile = profiles(String(decoding: body, as: UTF8.self))
        XCTAssertEqual(alerts(profile).map(\.label), ["Office policy"])
        XCTAssertFalse(String(describing: profile).contains("DO-NOT-SHOW"))
        XCTAssertEqual(profiles("", code: 13).status, .unavailable)
        XCTAssertEqual(profiles("bad xml").status, .unavailable)
    }

    func testSystemExtensionAndKernelInventories() {
        func collect(_ sys: CommandResult, _ kernel: CommandResult) -> CollectionResult {
            ClassicCollectors.extensions(MacHuntCore.Host(run: { cmd,_ in cmd.hasSuffix("kmutil") ? kernel : sys }))
        }
        let zero = CommandResult(0, "0 extension(s)")
        let stock = CommandResult(0, "com.apple.iokit.IOStorageFamily")
        XCTAssertTrue(collect(zero, stock).observations.isEmpty)
        let thirdParty = collect(CommandResult(0, "1 extension(s)\n* * ABCD org.example.filter (1/1) Example [activated enabled]"),
                                 CommandResult(0, "org.example.legacy"))
        XCTAssertEqual(thirdParty.observations.map(\.id), ["system:org.example.filter", "kernel:org.example.legacy"])
        XCTAssertEqual(alerts(thirdParty).map(\.id), ["kernel:org.example.legacy"])
        XCTAssertEqual(collect(zero, CommandResult(1, "")).status, .partial)
        XCTAssertEqual(collect(CommandResult(0, "strange"), CommandResult(0, "strange")).status, .unavailable)
    }

    func testProcessLookupUsesExecutablePathWithSpacesAndNoArguments() {
        var host = MacHuntCore.Host(run: { _,_ in CommandResult(0, "95 /Applications/Example Helper.app/Contents/MacOS/Helper\n96 /bin/test") })
        host.signature = { _ in SigningInfo("developerID", team: "VENDOR") }
        let normal = ClassicCollectors.processes(host)
        XCTAssertEqual(normal.observations.first?.fields["target"], target)
        XCTAssertTrue(alerts(normal).isEmpty)
        host.signature = { _ in SigningInfo("adhoc") }
        XCTAssertEqual(alerts(ClassicCollectors.processes(host)).count, 1)
        host.run = { _,_ in CommandResult(1, "") }
        XCTAssertEqual(ClassicCollectors.processes(host).status, .unavailable)
        host.run = { _,_ in CommandResult(0, "unknown") }
        XCTAssertEqual(ClassicCollectors.processes(host).status, .unavailable)
    }

    func testSocketsRecordLocalEvidenceAndShareWithoutAddresses() {
        var host = MacHuntCore.Host(run: { _,_ in CommandResult(0, "p123\ncExample\nf15\nn127.0.0.1:3100") })
        let normal = ClassicCollectors.sockets(host)
        XCTAssertEqual(normal.status, .complete)
        XCTAssertEqual(normal.observations.count, 2)
        host.run = { _,_ in CommandResult(0, "p123\ncExample\nn192.0.2.1:443\nn192.0.2.2:8080") }
        let more = ClassicCollectors.sockets(host)
        XCTAssertEqual(more.observations.first?.fields["sockets"], "2")
        XCTAssertEqual(more.observations.first?.fields["endpoints"], "192.0.2.1:443, 192.0.2.2:8080")
        let local = ScanReport(schemaVersion: 3, scannedAt: "2026-01-01T12:00:00Z", modules: [more],
                               findings: [], isSample: false, isShared: false)
        let share = GuidedAnalysis.share(local)
        XCTAssertFalse(String(describing: share).contains("192.0.2"))
        host.run = { _,_ in CommandResult(1, "") }
        XCTAssertEqual(ClassicCollectors.sockets(host).status, .unavailable)
        host.run = { _,_ in CommandResult(0, "unrecognized text") }
        XCTAssertEqual(ClassicCollectors.sockets(host).status, .unavailable)
    }

    func testDNSHostsAndProxyTreatNewOverridesAsReviewable() {
        var host = MacHuntCore.Host(run: { _,args in
            CommandResult(0, args == ["--dns"] ? "DNS configuration\n nameserver[0] : 2001:db8::1" : "<dictionary> {\n HTTPEnable : 0\n}")
        }, read: { _ in Data("127.0.0.1 localhost\n::1 localhost".utf8) })
        let normal = ClassicCollectors.networkSettings(host)
        XCTAssertEqual(normal.status, .complete)
        XCTAssertTrue(alerts(normal).isEmpty)
        XCTAssertEqual(normal.observations.first?.fields["address"], "2001:db8::1")
        host.read = { _ in Data("127.0.0.1 localhost\n127.0.0.1 local.example".utf8) }
        host.run = { _,args in CommandResult(0, args == ["--proxy"] ? "<dictionary> {\n HTTPSEnable : 1\n}" : "DNS configuration") }
        XCTAssertEqual(alerts(ClassicCollectors.networkSettings(host)).map(\.id), ["hosts", "proxy:HTTPSEnable"])
        host.read = { _ in nil }
        XCTAssertEqual(ClassicCollectors.networkSettings(host).status, .partial)
        host.read = { _ in Data("invalid-address thing.example".utf8) }
        XCTAssertEqual(ClassicCollectors.networkSettings(host).status, .partial)
    }

    func testBrowserReadsVersionedManifestAndDeclaredAccess() {
        let id = String(repeating: "a", count: 32)
        let base = home + "/Library/Application Support/Google/Chrome"
        var host = MacHuntCore.Host(run: { _,_ in CommandResult(0, "") }, list: {
            switch $0 {
            case base: return ["Default"]
            case base + "/Default/Extensions": return [id]
            case base + "/Default/Extensions/" + id: return ["1.0", "10.0", "2.0"]
            default: return []
            }
        })
        host.read = { path in
            path.hasSuffix("/10.0/manifest.json") ? Data(#"{"name":"Reader","permissions":["storage"]}"#.utf8) : nil
        }
        let normal = ClassicCollectors.browserExtensions(host)
        XCTAssertEqual(normal.status, .complete)
        XCTAssertEqual(normal.observations.first?.fields["version"], "10.0")
        XCTAssertTrue(alerts(normal).isEmpty)
        host.read = { _ in Data(#"{"name":"Reader","host_permissions":["<all_urls>"]}"#.utf8) }
        XCTAssertEqual(alerts(ClassicCollectors.browserExtensions(host)).count, 1)
        host.read = { _ in nil }
        XCTAssertEqual(ClassicCollectors.browserExtensions(host).status, .partial)
        host.read = { _ in Data("not JSON".utf8) }
        XCTAssertEqual(ClassicCollectors.browserExtensions(host).status, .partial)
    }

    func testPrivilegedFileInventoryReportsUnfinishedWalkAndIgnoresTruncatedRecord() {
        var host = MacHuntCore.Host(run: { _,_ in CommandResult(0, "") }, list: { _ in [] }, exists: { $0 == "/Applications" || $0 == "/private/tmp" })
        XCTAssertTrue(ClassicCollectors.privilegedFiles(host, deep: false).observations.isEmpty)
        host.run = { _,args in
            XCTAssertTrue(args.contains("-print0"))
            XCTAssertFalse(args.contains("-maxdepth"))
            return CommandResult(0, "/private/tmp/harmless-fixture\0")
        }
        let present = ClassicCollectors.privilegedFiles(host, deep: true)
        XCTAssertEqual(alerts(present).first?.severity, .high)
        host.run = { _,_ in CommandResult(1, "/Applications/fixture\0") }
        XCTAssertEqual(ClassicCollectors.privilegedFiles(host, deep: false).status, .partial)
        host.run = { _,_ in CommandResult(0, "/private/tmp/truncated") }
        let malformed = ClassicCollectors.privilegedFiles(host, deep: false)
        XCTAssertEqual(malformed.status, .partial)
        XCTAssertTrue(malformed.observations.isEmpty)
    }

    func testRecentFileTimesUseBoundedWindowAndIgnoreUnrelatedPaths() {
        var host = MacHuntCore.Host(run: { _,args in
            XCTAssertTrue(args.contains("-7")); return CommandResult(0, "")
        }, list: { _ in [] }, exists: { $0 == "/Library/LaunchAgents" })
        XCTAssertEqual(ClassicCollectors.recentFiles(host).status, .complete)
        host.run = { _,_ in CommandResult(0, "/Library/LaunchAgents/org.example.test.plist\0/Library/LaunchAgents/com.apple.test.plist\0") }
        XCTAssertEqual(ClassicCollectors.recentFiles(host).observations.map(\.label), ["org.example.test.plist"])
        host.run = { _,_ in CommandResult(13, "") }
        XCTAssertEqual(ClassicCollectors.recentFiles(host).status, .partial)
        host.run = { _,_ in CommandResult(0, "/not-a-search-root/example\0") }
        let malformed = ClassicCollectors.recentFiles(host)
        XCTAssertEqual(malformed.status, .partial)
        XCTAssertTrue(malformed.observations.isEmpty)
    }

    func testShellStartupPointsToLineAndNeverIncludesSource() {
        let path = home + "/.zprofile"
        var host = MacHuntCore.Host(list: { _ in [] }, exists: { $0 == path })
        host.read = { _ in Data("# python3 -c harmless\nexport LANG=C".utf8) }
        XCTAssertTrue(ClassicCollectors.shellStartup(host).observations.isEmpty)
        host.read = { _ in Data("# a comment\npython3 -c 'print(\"PRIVATE-FIXTURE\")'".utf8) }
        let finding = ClassicCollectors.shellStartup(host)
        XCTAssertEqual(alerts(finding).first?.fields["line"], "2")
        XCTAssertFalse(String(describing: finding).contains("PRIVATE-FIXTURE"))
        host.read = { _ in nil }
        XCTAssertEqual(ClassicCollectors.shellStartup(host).status, .partial)
        host.read = { _ in Data([255]) }
        XCTAssertEqual(ClassicCollectors.shellStartup(host).status, .partial)
    }

    func testPathIndicatorsDistinguishAbsentUnavailableAndDifferentPublisher() {
        var host = emptyDirectories()
        let launch = CollectionResult("launch-items", "Startup items")
        XCTAssertTrue(ClassicCollectors.indicators(host, launch: launch).observations.isEmpty)
        host.exists = { $0 == "/private/tmp/Updater.app" }
        let one = ClassicCollectors.indicators(host, launch: launch)
        XCTAssertEqual(alerts(one).first?.confidence, .low)
        var items = launch
        items.observations = [Observation("/Library/LaunchAgents/com.apple.example.plist", "Fixture",
                                           fields: ["signing": "developerID", "target": target])]
        XCTAssertEqual(alerts(ClassicCollectors.indicators(host, launch: items)).count, 2)
        items.status = .partial
        items.observations[0].fields.removeValue(forKey: "signing")
        XCTAssertEqual(ClassicCollectors.indicators(host, launch: items).status, .partial)
        XCTAssertEqual(alerts(ClassicCollectors.indicators(host, launch: items)).count, 1)
        XCTAssertEqual(ClassicCollectors.indicators(MacHuntCore.Host(), launch: launch).status, .unavailable)
    }
}
