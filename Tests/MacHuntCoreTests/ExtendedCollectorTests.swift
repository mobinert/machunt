import Foundation
import XCTest
@testable import MacHuntCore

final class ExtendedCollectorTests: XCTestCase {
    typealias E = ExtendedCollectors
    let home = "/Users/example"
    func xml(_ obj: [String: Any]) -> Data {
        try! PropertyListSerialization.data(fromPropertyList: obj, format: .xml, options: 0)
    }
    func plistText(_ obj: [String: Any]) -> String { String(decoding: xml(obj), as: UTF8.self) }
    func local(files: [String: Data] = [:], dirs: [String: [String]] = [:],
               run: @escaping (String, [String]) -> CommandResult = { _, _ in CommandResult(1, "") }) -> MacHuntCore.Host {
        MacHuntCore.Host(home: home, isRoot: true, run: run, read: { files[$0] },
             list: { dirs[$0] ?? [] }, exists: { files[$0] != nil || dirs[$0] != nil },
             signature: { _ in SigningInfo("developerID", team: "SAMPLE") })
    }

    func testPrivacyReadsOnlySensitiveRecordedDecisions() {
        for (rows, expected) in [("", 0), (#"[{"service":"kTCCServiceCamera","client":"org.example.Camera","auth_value":3},{"service":"unknown","client":"x","auth_value":2}]"#, 2)] {
            let r = E.privacy(local { _, args in
                XCTAssertTrue(args.contains("-readonly"))
                XCTAssertTrue(args.contains(where: { $0.contains("immutable=1") }))
                return CommandResult(0, rows)
            })
            XCTAssertEqual(r.status, .complete)
            XCTAssertEqual(r.observations.count, expected)
            XCTAssertTrue(r.observations.allSatisfy { $0.fields["access"] == "limited" && $0.fields["service"] == "Camera" })
        }
        XCTAssertEqual(E.privacy(local()).status, .unavailable)
        let malformed = E.privacy(local { _, _ in CommandResult(0, "[{}]") })
        XCTAssertEqual(malformed.status, .partial); XCTAssertTrue(malformed.observations.isEmpty)
    }

    func testDownloadsUseIndexedMetadataAndCheckPaths() {
        let clean = E.downloads(local { _, _ in CommandResult(0, "") })
        XCTAssertEqual(clean.status, .complete); XCTAssertTrue(clean.observations.isEmpty)
        let r = E.downloads(local { _, args in
            XCTAssertTrue(args.last?.contains("kMDItemDownloadedDate") == true)
            return CommandResult(0, args.contains(self.home + "/Downloads") ? self.home + "/Downloads/Photo App.dmg\0" : "")
        })
        XCTAssertEqual(r.observations.first?.label, "Photo App.dmg"); XCTAssertEqual(r.status, .complete)
        XCTAssertEqual(E.downloads(local()).status, .unavailable)
        let invalid = E.downloads(local { _, _ in CommandResult(0, "/out/of/scope\0") })
        XCTAssertEqual(invalid.status, .partial); XCTAssertTrue(invalid.observations.isEmpty)
    }

    func testAccountsDistinguishHiddenAccountsAndIgnoreCommentedSudoPolicy() {
        let sudo = "/etc/sudoers.d"
        for hidden in [false, true] {
            let host = local(files: [sudo + "/local": Data("# NOPASSWD: historical comment".utf8)], dirs: [sudo: ["local"]]) { _, args in
                if args.contains("GroupMembership") { return CommandResult(0, self.plistText(["dsAttrTypeStandard:GroupMembership": ["tester"]])) }
                if args.contains("-list") { return CommandResult(0, "one_service 333\ntester 501") }
                return CommandResult(0, self.plistText(["dsAttrTypeStandard:UserShell": ["/bin/zsh"], "dsAttrTypeNative:IsHidden": [hidden ? "1" : "0"]]))
            }
            let r = E.accounts(host); XCTAssertEqual(r.status, .complete)
            XCTAssertEqual(r.observations.first(where: { $0.id == "user:tester" })?.severity, hidden ? .medium : .info)
            XCTAssertEqual(r.observations.first { $0.id.hasSuffix("/local") }?.severity, .info)
        }
        var denied = MacHuntCore.Host(); denied.isRoot = false
        XCTAssertEqual(E.accounts(denied).status, .unavailable)
        XCTAssertNotEqual(E.accounts(local { _, _ in CommandResult(0, "malformed") }).status, .complete)
    }

    func testAuthorizedKeysNeverExportKeyBytesOrComments() throws {
        let dir = home + "/.ssh", path = dir + "/authorized_keys"
        XCTAssertTrue(E.ssh(local()).observations.isEmpty)
        let type = "ssh-ed25519"
        let blob = Data([0, 0, 0, UInt8(type.utf8.count)] + Array(type.utf8) + [0,0,0,32] + Array(repeating: UInt8(7), count: 32)).base64EncodedString()
        let line = "\(type) \(blob) private.fixture@example.invalid"
        let r = E.ssh(local(files: [path: Data(line.utf8)], dirs: [dir: ["authorized_keys"]]))
        XCTAssertEqual(r.status, .complete); XCTAssertEqual(r.observations.first?.fields["count"], "1")
        let encoded = String(decoding: try JSONEncoder().encode(r), as: UTF8.self)
        XCTAssertFalse(encoded.contains(blob)); XCTAssertFalse(encoded.contains("private.fixture"))
        let malformed = E.ssh(local(files: [path: Data("unrecognized".utf8)], dirs: [dir: ["authorized_keys"]]))
        XCTAssertEqual(malformed.status, .partial); XCTAssertTrue(malformed.observations.isEmpty)
        XCTAssertEqual(E.ssh(MacHuntCore.Host()).status, .unavailable)
    }

    func testNeighborsDeduplicateByInterfaceAndAddress() {
        let row = "? (192.0.2.1) at 02:11:22:33:44:55 on en0 ifscope [ethernet]"
        func neighbors(_ extra: String) -> CollectionResult {
            E.neighbors(local { cmd, _ in
                cmd.contains("route") ? CommandResult(0, "gateway: 192.0.2.1") : CommandResult(0, row + "\n" + extra)
            })
        }
        XCTAssertEqual(neighbors(row).observations.filter { $0.severity != .info }.count, 0)
        XCTAssertEqual(neighbors(row.replacingOccurrences(of: "192.0.2.1", with: "192.0.2.2")).observations.filter { $0.severity == .low }.count, 1)
        let tunnel = E.neighbors(local { cmd, _ in CommandResult(0, cmd.contains("route") ? "interface: utun2" : "") })
        XCTAssertEqual(tunnel.status, .complete)
        XCTAssertEqual(tunnel.observations.first?.fields["interface"], "utun2")
        XCTAssertEqual(neighbors("malformed").status, .partial)
        XCTAssertEqual(E.neighbors(MacHuntCore.Host()).status, .unavailable)
    }

    func testXProtectDistinguishesExplicitOffFromUnset() {
        let base = "/Library/Apple/System/Library/CoreServices/XProtect"
        let files = [base + ".bundle/Contents/Info.plist": xml(["CFBundleShortVersionString": "100"]),
                     base + ".app/Contents/Info.plist": xml(["CFBundleVersion": "42"])]
        for value in ["0", "1", "unset"] {
            let r = E.xprotect(local(files: files) { _, _ in CommandResult(0, value) })
            XCTAssertEqual(r.status, value == "unset" ? .partial : .complete)
            XCTAssertEqual(r.observations.filter { $0.severity == .medium }.count, value == "0" ? 2 : 0)
        }
        XCTAssertEqual(E.xprotect(MacHuntCore.Host()).status, .unavailable)
    }

    func testEnvironmentInspectsKeysWithoutExportingValues() throws {
        let dir = "/Library/LaunchAgents", path = dir + "/org.example.plist"
        func inventory(_ data: Data?) -> CollectionResult {
            let host = local(files: data.map { [path: $0] } ?? [:], dirs: [dir: ["org.example.plist"]])
            return E.environment(host, items: E.launchTargets(host))
        }
        XCTAssertEqual(inventory(xml(["Label": "sample"])).status, .complete)
        let flagged = inventory(xml(["EnvironmentVariables": ["DYLD_LIBRARY_PATH": "sensitive.marker"]]))
        XCTAssertEqual(flagged.observations.first?.severity, .medium)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(flagged), as: UTF8.self).contains("sensitive.marker"))
        XCTAssertEqual(inventory(nil).status, .partial); XCTAssertEqual(inventory(Data("bad".utf8)).status, .partial)
    }

    func testTrustUnderstandsEmptyDomainsAndUnknownFormats() {
        let empty = "SecTrustSettingsCopyCertificates: No Trust Settings were found."
        XCTAssertEqual(E.trust(local { _, _ in CommandResult(1, empty) }).status, .complete)
        let r = E.trust(local { _, args in args.contains("-d") ? CommandResult(1, empty) :
                CommandResult(0, "Number of trusted certs = 1\nCert 0: Test CA\nSecTrustSettingsResult : kSecTrustSettingsResultDeny") })
        XCTAssertEqual(r.observations.count, 1); XCTAssertEqual(r.observations.first?.fields["scope"], "user")
        XCTAssertTrue(r.observations.first?.explanation.contains("custom trust rule") == true)
        XCTAssertEqual(E.trust(local { _, _ in CommandResult(0, "unexpected") }).status, .unavailable)
        XCTAssertEqual(E.trust(MacHuntCore.Host()).status, .unavailable)
    }

    func testLogIsOptionalAndNeverCopiesLogContents() throws {
        let disabled = E.logs(local { _, _ in XCTFail("The default scan ran the log query"); return CommandResult(0,"") }, deep: false)
        XCTAssertEqual(disabled.status, .unavailable)
        XCTAssertEqual(E.logs(local { _, _ in CommandResult(0, #"{"finished":1}"#) }, deep: true).status, .complete)
        let row = #"{"processImagePath":"/Applications/Example.app/MacOS/App","eventMessage":"Wrote /tmp/private.fixture"}"#
        let r = E.logs(local { _, _ in CommandResult(0, row) }, deep: true)
        XCTAssertEqual(r.observations.first?.fields["count"], "1")
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(r), as: UTF8.self).contains("private.fixture"))
        XCTAssertEqual(E.logs(MacHuntCore.Host(), deep: true).status, .unavailable)
        XCTAssertEqual(E.logs(local { _, _ in CommandResult(0,"invalid") }, deep: true).status, .partial)
    }

    func testReceiptClaimsAreIndependentOfSignatureAndAbsenceIsInformational() {
        let dir = "/Library/LaunchAgents", plist = dir + "/test.plist", target = "/Applications/App"
        for owner in ["", "org.example.installer", "malformed", "denied"] {
            let host = local(files: [plist: xml(["Program": target])], dirs: [dir: ["test.plist"]]) { _, args in
                XCTAssertEqual(args, ["--file-info-plist", target])
                if owner == "denied" { return CommandResult(1, "") }
                if owner == "malformed" { return CommandResult(0, self.plistText(["path": target, "path-info": [["key": 9]]])) }
                return CommandResult(0, self.plistText(["path": target, "path-info": owner.isEmpty ? [] : [["pkgid": owner]]]))
            }
            let r = E.receipts(host, items: E.launchTargets(host))
            if ["denied","malformed"].contains(owner) { XCTAssertNotEqual(r.status, .complete); continue }
            XCTAssertEqual(r.status, .complete)
            XCTAssertEqual(r.observations.first?.fields["receiptStatus"], owner.isEmpty ? "unclaimed" : "claimed")
            XCTAssertEqual(r.observations.first?.fields["receipt"], owner.isEmpty ? nil : owner)
            XCTAssertEqual(r.observations.first?.severity, .info)
        }
    }

    func testPrivilegedHelpersInspectFileOwnershipAndSignature() {
        for (stat, expected) in [("0 755 Regular File", Severity.info), ("501 777 Regular File", .high)] {
            let host = local(dirs: [E.helperDirectory: ["sample"]]) { _, _ in CommandResult(0, stat) }
            let r = E.helpers(host)
            XCTAssertEqual(r.status, .complete); XCTAssertEqual(r.observations.first?.severity, expected)
            XCTAssertEqual(r.observations.first?.fields["team"], "SAMPLE")
        }
        let malformed = local(dirs: [E.helperDirectory: ["x"]]) { _, _ in CommandResult(0,"unknown") }
        XCTAssertEqual(E.helpers(malformed).status, .partial)
        XCTAssertEqual(E.helpers(MacHuntCore.Host()).status, .unavailable)
    }

    func testEntitlementsDeclaredKeysNeverImplyPrivacyGrants() {
        let dirs = ["/Applications":["Sample.app"]]
        for (output, expected) in [("", ""), (plistText(["com.apple.security.device.camera": true, "disabled": false]), "com.apple.security.device.camera")] {
            let host = local(dirs: dirs) { _, _ in CommandResult(0, output) }
            let r = E.entitlements(host)
            XCTAssertEqual(r.status, .complete); XCTAssertEqual(r.observations.first?.fields["capabilities"], expected)
            XCTAssertTrue(r.observations.first?.explanation.contains("grants are checked separately") == true)
        }
        XCTAssertEqual(E.entitlements(local(dirs: dirs) { _, _ in CommandResult(0, "invalid") }).status, .partial)
        XCTAssertEqual(E.entitlements(local(dirs: dirs)).status, .partial)
    }

    func testNativeMessagingHostUsesBrowserSpecificExtensionLists() throws {
        let base = home + "/Library/Application Support/"
        for (browser, relative, field) in [("Chrome","Google/Chrome","allowed_origins"),("Firefox","Mozilla","allowed_extensions")] {
            let dir = base + relative + "/NativeMessagingHosts", path = dir + "/sample.json"
            let manifest: [String:Any] = ["name":"org.example.host","path":"/Applications/App/helper","type":"stdio",field:["org.example.addon"]]
            let json = try JSONSerialization.data(withJSONObject: manifest)
            var host = local(files: [path: json], dirs: [dir:["sample.json"]])
            let r = E.nativeHosts(host); XCTAssertEqual(r.status, .complete); XCTAssertEqual(r.observations.first?.fields["browser"], browser)
            host.signature = { _ in SigningInfo("invalid") }
            XCTAssertEqual(E.nativeHosts(host).observations.first?.severity, .medium)
            host.read = { _ in Data("bad".utf8) }
            XCTAssertEqual(E.nativeHosts(host).status, .partial)
        }
        XCTAssertTrue(E.nativeHosts(local()).observations.isEmpty)
        XCTAssertEqual(E.nativeHosts(MacHuntCore.Host()).status, .unavailable)
    }

    func testNativeHostSameCountMembershipChangeIsVisibleWithoutRawOrigins() throws {
        let dir = home + "/Library/Application Support/Google/Chrome/NativeMessagingHosts"
        func summary(_ allowed: [String]) throws -> Observation {
            let manifest: [String:Any] = ["name":"org.example.helper","path":"/Applications/App/helper","type":"stdio","allowed_origins":allowed]
            let host = local(files: [dir + "/sample.json":try JSONSerialization.data(withJSONObject: manifest)], dirs:[dir:["sample.json"]])
            return try XCTUnwrap(E.nativeHosts(host).observations.first)
        }
        let a = "chrome-extension://sample-alpha/", b = "chrome-extension://sample-beta/", c = "chrome-extension://sample-gamma/"
        let earlier = try summary([a,b])
        let reordered = try summary([b,a,a])
        let changed = try summary([a,c])
        XCTAssertEqual(earlier.fields["origins"]?.count, 64)
        XCTAssertEqual(earlier.fields["origins"], reordered.fields["origins"])
        XCTAssertEqual(earlier.fields["extensions"], changed.fields["extensions"])
        XCTAssertNotEqual(earlier.fields["origins"], changed.fields["origins"])
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(earlier), as: UTF8.self).contains("sample-alpha"))
    }

    func testExtendedCollectorIdentifiersAndBaselineMarker() {
        let ids = E.collect(local(), deep: false).map(\.module)
        XCTAssertEqual(ids, ["privacy-grants","downloads","baseline","accounts","ssh-trust","network-neighbors","xprotect",
                             "launch-environment","trust-settings","unified-log","receipts","privileged-helpers","entitlements","native-hosts"])
    }
}
