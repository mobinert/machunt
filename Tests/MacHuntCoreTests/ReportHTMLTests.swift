import XCTest
@testable import MacHuntCore

final class ReportHTMLTests: XCTestCase {
    private func finding(_ title: String, _ severity: Severity = .medium, evidence: [String: String] = [:]) -> Finding {
        Finding(id: "rule.example", title: title, explanation: "A local observation.", guidance: "Check the installed app.",
                severity: severity, confidence: .medium, module: "items", evidence: evidence)
    }

    private func report(_ findings: [Finding], _ modules: [CollectionResult] = []) -> ScanReport {
        ScanReport(schemaVersion: 3, scannedAt: "2026-01-02T11:00:00Z", modules: modules, findings: findings,
                   isSample: false, isShared: false)
    }

    func testOnlyThreeHighestPriorityAppearBeforeOverflow() throws {
        let h = ReportHTML.render(report([finding("Low item", .low), finding("First high", .high),
                                          finding("Second high", .high), finding("Critical item", .critical)]))
        let content = try XCTUnwrap(h.range(of: "<div class=\"tags\">")).lowerBound
        let body = String(h[content...])
        let segments = body.components(separatedBy: "<details class=\"more\">")
        XCTAssertEqual(segments.count, 2)
        XCTAssertTrue(segments[0].contains("Critical item"))
        XCTAssertTrue(segments[0].contains("First high"))
        XCTAssertTrue(segments[0].contains("Second high"))
        XCTAssertFalse(segments[0].contains("Low item"))
        XCTAssertTrue(segments[1].contains("Low item"))
        XCTAssertTrue(try XCTUnwrap(body.range(of: "Critical item")).lowerBound < XCTUnwrap(body.range(of: "First high")).lowerBound)
    }

    func testEscapesUntrustedStringsAcrossFindingsAndCoverage() {
        let hostile = "<img src=x>&\"'\u{202e}demo"
        let obs = Observation("test", hostile, fields: [hostile: hostile])
        let module = CollectionResult("items", hostile, status: .partial, observations: [obs], note: hostile)
        let h = ReportHTML.render(report([finding(hostile, evidence: [hostile: hostile])], [module]))
        XCTAssertFalse(h.contains(hostile))
        XCTAssertFalse(h.contains("<img"))
        XCTAssertTrue(h.contains("&lt;img src=x&gt;&amp;&quot;&#39;U+202Edemo"))
        XCTAssertTrue(h.contains("default-src 'none'"))
        XCTAssertFalse(h.contains("<script"))
    }

    func testBeforeAndAfterAccessibleWithoutScripts() {
        let values = ["oldTarget": "before", "newTarget": "after", "oldTeam": "OLD-SIGNER", "newTeam": "NEW-SIGNER"]
        let h = ReportHTML.render(report([finding("Changed item", .high, evidence: values)]))
        XCTAssertTrue(h.contains("<legend>Compare this item</legend>"))
        for suffix in ["before", "after"] {
            XCTAssertTrue(h.contains("id=\"snapshot-0-\(suffix)\""))
            XCTAssertTrue(h.contains("for=\"snapshot-0-\(suffix)\""))
        }
        XCTAssertTrue(h.contains("OLD-SIGNER"))
        XCTAssertTrue(h.contains("NEW-SIGNER"))
    }

    func testDeniedReadExplainsIncompleteCoverage() {
        let h = ReportHTML.render(report([], [.init("privacy", "Privacy database", status: .unavailable, note: "Access denied")]))
        XCTAssertTrue(h.contains("0 of 1 checks complete"))
        XCTAssertTrue(h.contains("Access denied"))
        XCTAssertTrue(h.contains("Unavailable"))
        XCTAssertTrue(h.contains("No findings were recorded"))
    }
}
