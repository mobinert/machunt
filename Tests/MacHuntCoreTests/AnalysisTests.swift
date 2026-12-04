import Foundation
import XCTest
@testable import MacHuntCore

final class AnalysisTests: XCTestCase {
    private func scan(_ fields: [String:String], status: Coverage = .complete, severity: Severity = .info) -> Snapshot {
        Snapshot(id:UUID().uuidString,scannedAt:"2026-11-01T00:00:00Z",modules:[
            CollectionResult("launch-items","Login helpers",status:status,observations:[
                Observation("helper","Local helper",fields:fields,severity:severity)]),
            CollectionResult("baseline","Reviewed changes")])
    }

    func testChangedHelperHasOneExplainedFindingWithReceiptInAllFormats() throws {
        let demo = GuidedAnalysis.demo()
        XCTAssertEqual(demo.findings.count,1)
        let f = try XCTUnwrap(demo.findings.first)
        XCTAssertEqual(f.severity,.high)
        XCTAssertNotEqual(f.evidence["oldTarget"],f.evidence["newTarget"])
        XCTAssertNotEqual(f.evidence["oldTeam"],f.evidence["newTeam"])
        XCTAssertEqual(f.evidence["receipt"],"org.example.photo-import")
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with:ReportOutput.json(demo,host:"Example Mac",privileged:false,reportFile:"report.txt")) as? [String:Any])
        XCTAssertEqual((json["findings"] as? [[String:Any]])?.count,1)
        for key in ["tool","host","scanned_at","privileged","report_file","score","grade","counts"] { XCTAssertNotNil(json[key]) }
        for s in [ReportOutput.text(demo),ReportHTML.render(demo)] {
            XCTAssertTrue(s.contains("DEMO-IMPORT"))
            XCTAssertTrue(s.contains("DEMO-SHELF"))
            XCTAssertTrue(s.contains(f.title))
        }
    }

    func testInMemoryPlistAndReceiptThroughProductionCollectors() throws {
        func snapshot(target: String, team: String, claimed: Bool) throws -> Snapshot {
            let path = "/Library/LaunchAgents/fixture.plist"
            let file = try PropertyListSerialization.data(fromPropertyList:["Label":"Fixture","Program":target],format:.binary,options:0)
            let claims = claimed ? [["pkgid":"org.example.fixture"]] : []
            let receipt = try PropertyListSerialization.data(fromPropertyList:["path":target,"path-info":claims] as [String:Any],format:.xml,options:0)
            let host = MacHuntCore.Host(run:{ _,_ in CommandResult(0,String(decoding:receipt,as:UTF8.self)) },
                            read:{ $0 == path ? file : nil },list:{ $0 == "/Library/LaunchAgents" ? ["fixture.plist"] : [] },
                            signature:{ _ in SigningInfo("developerID",team:team) },sha256:{ _ in "fixture-hash" })
            return Snapshot(id:UUID().uuidString,scannedAt:"2026-11-01T00:00:00Z",modules:[
                ClassicCollectors.launchItems(host),
                ExtendedCollectors.receipts(host,items:ExtendedCollectors.launchTargets(host))
            ])
        }
        let old = try snapshot(target:"/Applications/ExampleA",team:"FIRST",claimed:true)
        let new = try snapshot(target:"/Applications/ExampleB",team:"SECOND",claimed:false)
        let result = GuidedAnalysis.report(new,baseline:old)
        XCTAssertEqual(result.findings.count,1)
        let fields = try XCTUnwrap(result.findings.first?.evidence)
        XCTAssertEqual(fields["oldTarget"],"/Applications/ExampleA")
        XCTAssertEqual(fields["newTeam"],"SECOND")
        XCTAssertEqual(fields["receipt"],"No installer package claimed this file.")
    }

    func testHashOnlyUpdateAndUnknownSignatures() throws {
        let before = scan(["target":"A","team":"ONE","signing":"developerID","hash":"old"])
        let after = scan(["target":"A","team":"ONE","signing":"developerID","hash":"new"])
        XCTAssertEqual(GuidedAnalysis.report(after,baseline:before).findings.first?.severity,.low)
        let missing = scan(["target":"A","team":"unknown"],status:.partial)
        XCTAssertTrue(GuidedAnalysis.report(missing,baseline:before).findings.isEmpty)
        XCTAssertTrue(GuidedAnalysis.report(after,baseline:nil).findings.isEmpty)
        let raised = scan(["target":"B","team":"TWO"],severity:.high)
        XCTAssertEqual(GuidedAnalysis.report(raised,baseline:before).findings.count,1)
    }

    func testCorrelationRequiresOneMatchingStartupTarget() throws {
        let old = scan(["target":"/Example/Old","team":"ONE"])
        var new = scan(["target":"/Example/New","team":"TWO"])
        let running = Observation("/Example/New","Running helper",fields:["target":"/Example/New"],severity:.low,
                                  explanation:"Observed in the process list.")
        new.modules.append(CollectionResult("processes","Running programs",observations:[running]))
        let combined = GuidedAnalysis.report(new,baseline:old)
        XCTAssertEqual(combined.findings.count,1)
        XCTAssertNotNil(combined.findings.first?.evidence["processes"])
        new.modules[0].observations.append(Observation("second registration","Another helper",fields:["target":"/Example/New"]))
        XCTAssertTrue(GuidedAnalysis.report(new,baseline:old).findings.contains { $0.module == "processes" })
    }

    func testDifferentPrivilegeContextsCannotProduceChanges() {
        var first = scan(["target":"A"])
        var next = scan(["target":"B"])
        first.scope = "system"
        next.scope = "user"
        let result = GuidedAnalysis.report(next,baseline:first)
        XCTAssertTrue(result.findings.isEmpty)
        XCTAssertTrue(result.modules.last?.note.contains("different permission level") == true)
    }

    func testDeniedReadsCannotCreateRemovalsOrDeductPoints() throws {
        let before = scan(["target":"x"])
        var after = scan([:],status:.unavailable)
        after.modules[0].observations = []
        let report = GuidedAnalysis.report(after,baseline:before)
        XCTAssertTrue(report.findings.isEmpty)
        let data = try ReportOutput.json(report,host:"host",privileged:false,reportFile:"report.txt")
        XCTAssertEqual((try JSONSerialization.jsonObject(with:data) as? [String:Any])?["score"] as? Int,100)
    }

    func testNoPrivateCanariesInSharedFiles() throws {
        let secret = "PRIVATE-canary-905"
        var source = GuidedAnalysis.demo()
        source.findings[0].id = "/Users/" + secret
        source.findings[0].title = secret
        source.findings[0].explanation = secret
        source.findings[0].guidance = secret
        source.findings[0].evidence = [secret:secret]
        source.modules[0].title = secret
        source.modules[0].note = secret
        source.modules[0].observations = [Observation(secret,secret)]
        let report = GuidedAnalysis.share(source)
        let json = try ReportOutput.json(report,host:secret,privileged:false,reportFile:secret)
        for body in [ReportHTML.render(report), ReportOutput.text(report),String(decoding:json,as:UTF8.self)] {
            XCTAssertFalse(body.contains(secret))
            XCTAssertFalse(body.contains("DEMO-IMPORT"))
        }
        XCTAssertEqual(report.findings.count,1)
    }

    func testAtomicAcceptancePartialCoverageAndStaleCandidates() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:root) }
        let store = ScanStore(directory:root)
        let initial = scan(["target":"initial","team":"ONE"])
        var next = scan(["target":"second","team":"TWO","hash":"identical"])
        next.modules[0].observations.append(Observation("other","Other helper",fields:["target":"extra"]))
        try store.saveCandidate(initial,comparedWith:nil)
        XCTAssertNil(try store.baseline())
        XCTAssertEqual(try store.accept(),initial.id)
        try store.saveCandidate(next,comparedWith:initial.id)
        XCTAssertEqual(try store.baseline()?.id,initial.id)
        _ = try store.accept(next.id)
        let delayed = scan(["target":"stale"])
        try store.saveCandidate(delayed,comparedWith:initial.id)
        XCTAssertThrowsError(try store.accept(delayed.id))
        let partial = scan(["target":"second","hash":"identical"],status:.partial)
        try store.saveCandidate(partial,comparedWith:next.id)
        _ = try store.accept(partial.id)
        let observations = try XCTUnwrap(store.baseline()?.modules.first?.observations)
        XCTAssertEqual(Set(observations.map(\.id)),["helper","other"])
        XCTAssertEqual(observations.first { $0.id == "helper" }?.fields["team"],"TWO")
        XCTAssertThrowsError(try store.accept("../baseline"))
    }

    func testAcceptanceCannotAttributeOldPublisherToNewTarget() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:root) }
        let store = ScanStore(directory:root)
        let old = scan(["target":"/A","team":"OLD","signing":"developerID","hash":"old"])
        try store.saveCandidate(old,comparedWith:nil)
        _ = try store.accept(old.id)
        let unreadable = scan(["target":"/B","signing":"unknown"],status:.partial)
        let change = try XCTUnwrap(GuidedAnalysis.report(unreadable,baseline:old).findings.first)
        XCTAssertEqual(change.evidence["oldTeam"],"OLD")
        XCTAssertNil(change.evidence["newTeam"])
        try store.saveCandidate(unreadable,comparedWith:old.id)
        _ = try store.accept(unreadable.id)
        let accepted = try XCTUnwrap(store.baseline())
        XCTAssertEqual(accepted.modules[0].observations[0].fields,["target":"/B"])
        let verified = scan(["target":"/B","team":"NEW","signing":"developerID","hash":"new"])
        XCTAssertTrue(GuidedAnalysis.report(verified,baseline:accepted).findings.isEmpty)
    }

    func testVersionedJSONAndLegacySeveritiesRoundTrip() throws {
        for severity in [Severity.low,.medium,.high,.critical] {
            var sample = GuidedAnalysis.demo()
            sample.findings[0].severity = severity
            let data = try ReportOutput.json(sample,host:"Example",privileged:false,reportFile:"report.txt")
            XCTAssertEqual(try JSONDecoder().decode(ScanReport.self,from:data),sample)
        }
    }

    func testLiveReportsAndStateAreOwnerOnly() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at:root,withIntermediateDirectories:true)
        defer { try? FileManager.default.removeItem(at:root) }
        func mode(_ url:URL) throws -> Int {
            let attributes = try FileManager.default.attributesOfItem(atPath:url.path)
            return try XCTUnwrap(attributes[.posixPermissions] as? NSNumber).intValue & 0o777
        }
        let snapshot = scan(["target":"/Applications/Example"])
        let dest = root.appendingPathComponent("custom-output")
        let report = GuidedAnalysis.report(snapshot,baseline:nil)
        try ReportOutput.write(report,to:dest,host:"Example",privileged:false,scanID:snapshot.id)
        XCTAssertEqual(try mode(dest),0o700)
        for name in ["report.html","report.txt","report.json"] {
            XCTAssertEqual(try mode(dest.appendingPathComponent(name)),0o600)
        }
        XCTAssertEqual(try String(contentsOf:dest.appendingPathComponent(".gitignore"),encoding:.utf8),"*\n")
        let state = root.appendingPathComponent("state")
        let store = ScanStore(directory:state)
        XCTAssertNil(try store.baseline())
        XCTAssertFalse(FileManager.default.fileExists(atPath:state.path))
        try store.saveCandidate(snapshot,comparedWith:nil)
        _ = try store.accept(snapshot.id)
        XCTAssertEqual(try mode(state),0o700)
        for name in ["baseline.json","latest.json",snapshot.id + ".json","state.lock"] {
            XCTAssertEqual(try mode(state.appendingPathComponent(name)),0o600)
        }
    }

    func testBaselineReceiptIsLimitedToDetailedLiveReports() throws {
        let snapshot = scan(["target":"private-fixture"])
        let report = GuidedAnalysis.report(snapshot,baseline:nil)
        for (payload, hasReceipt) in [(report,true),(GuidedAnalysis.share(report),false),(GuidedAnalysis.demo(),false)] {
            let data = try ReportOutput.json(payload,host:"Example",privileged:false,reportFile:"report.txt",scanID:snapshot.id)
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with:data) as? [String:Any])
            XCTAssertEqual(json["scanID"] as? String,hasReceipt ? snapshot.id : nil)
        }
    }

    func testReportOutputRejectsOverwriteAndEscapesControlCharacters() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:root) }
        let host = "a\"b\\c\n雪"
        let demo = GuidedAnalysis.demo()
        try ReportOutput.write(demo,to:root,host:host,privileged:false)
        XCTAssertThrowsError(try ReportOutput.write(demo,to:root,host:"replacement",privileged:false))
        let json = try JSONSerialization.jsonObject(with:Data(contentsOf:root.appendingPathComponent("report.json"))) as? [String:Any]
        XCTAssertEqual(json?["host"] as? String,host)
    }
}
