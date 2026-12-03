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

    func testHashOnlyUpdateAndUnknownSignatures() throws {
        let before = scan(["target":"A","team":"ONE","hash":"old"])
        let after = scan(["target":"A","team":"ONE","hash":"new"])
        XCTAssertEqual(GuidedAnalysis.report(after,baseline:before).findings.first?.severity,.low)
        let missing = scan(["target":"A","team":"unknown"],status:.partial)
        XCTAssertTrue(GuidedAnalysis.report(missing,baseline:before).findings.isEmpty)
        XCTAssertTrue(GuidedAnalysis.report(after,baseline:nil).findings.isEmpty)
        let raised = scan(["target":"B","team":"TWO"],severity:.high)
        XCTAssertEqual(GuidedAnalysis.report(raised,baseline:before).findings.count,1)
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
        var next = scan(["target":"second","team":"TWO"])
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
        let partial = scan(["target":"second"],status:.partial)
        try store.saveCandidate(partial,comparedWith:next.id)
        _ = try store.accept(partial.id)
        let observations = try XCTUnwrap(store.baseline()?.modules.first?.observations)
        XCTAssertEqual(Set(observations.map(\.id)),["helper","other"])
        XCTAssertEqual(observations.first { $0.id == "helper" }?.fields["team"],"TWO")
        XCTAssertThrowsError(try store.accept("../baseline"))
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
