import Foundation
import AppKit
import MacHuntCore
import Darwin

let version = "3.0.0-rc.2"
let help = """
MacHunt \(version)
  machunt check [--open] [--deep] [--redact] [--output NEW_DIRECTORY]
  machunt demo [--open] [--output NEW_DIRECTORY]
  machunt baseline accept [--scan ID]

check writes an offline HTML report, JSON summary and text report in a new private folder.
--open shows the local HTML in your browser. --redact produces a shareable preview.
--deep includes a bounded unified-log check. --html, --json, and --no-desktop are accepted.
The native CLI keeps reports together in the output folder. The standalone v2 script is also available.
"""

func run(_ args: [String]) throws {
    if args == ["--version"] || args == ["-v"] { print("machunt v" + version); return }
    if args == ["--help"] || args == ["-h"] { print(help); return }
    let fm = FileManager.default
    let state = ProcessInfo.processInfo.environment["MACHUNT_STATE_DIR"].map { URL(fileURLWithPath:$0,isDirectory:true) }
        ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/MacHunt")
    let store = ScanStore(directory:state)
    if args.starts(with:["baseline","accept"]) {
        let tail = Array(args.dropFirst(2))
        guard tail.isEmpty || (tail.count == 2 && tail[0] == "--scan") else { throw MacHuntError(help) }
        let accepted = try store.accept(tail.last)
        print("Accepted scan " + accepted)
        return
    }
    let mode = args.first.map { $0.hasPrefix("-") ? "check" : $0 } ?? "check"
    guard ["check","demo"].contains(mode) else { throw MacHuntError(help) }
    var iterator = (args.first == mode ? Array(args.dropFirst()) : args).makeIterator()
    var output: String?
    var openReport = false, deep = false, shared = false
    while let arg = iterator.next() {
        switch arg {
        case "--open": openReport = true
        case "--deep": deep = true
        case "--redact": shared = true
        case "--html","--json","--no-desktop": break
        case "--output":
            guard output == nil, let value = iterator.next(), !value.hasPrefix("-"), !value.isEmpty else { throw MacHuntError("--output needs one new directory name.") }
            output = value
        default: throw MacHuntError("Unknown option " + arg + "\n" + help)
        }
    }
    let id = UUID().uuidString
    let destination = URL(fileURLWithPath:output ?? "machunt-scan-" + id, isDirectory:true).standardizedFileURL
    guard !fm.fileExists(atPath:destination.path) else { throw MacHuntError("Choose a new directory for this report.") }
    let report: ScanReport
    var candidate: Snapshot?
    var parent: String?
    if mode == "demo" { report = GuidedAnalysis.demo() }
    else {
        let baseline = try store.baseline()
        let host = Host.live()
        let modules = ClassicCollectors.collect(host,deep:deep) + ExtendedCollectors.collect(host,deep:deep)
        let snapshot = Snapshot(id:id,scannedAt:ISO8601DateFormatter().string(from:Date()),modules:modules,scope:host.isRoot ? "system" : "user")
        report = GuidedAnalysis.report(snapshot,baseline:baseline)
        if !shared { candidate = snapshot }
        parent = baseline?.id
    }
    let visible = shared ? GuidedAnalysis.share(report) : report
    try ReportOutput.write(visible,to:destination,host:mode == "demo" ? "Example Mac" : ProcessInfo.processInfo.hostName,
                           privileged:mode == "check" && geteuid() == 0, scanID:candidate?.id)
    if let candidate { try store.saveCandidate(candidate,comparedWith:parent) }
    let noun = visible.findings.count == 1 ? "finding" : "findings"
    print("\(visible.findings.count) \(noun). \(visible.modules.filter { $0.status == .complete }.count) of \(visible.modules.count) checks completed fully.")
    if shared && output == nil { print(destination.lastPathComponent + "/report.html") }
    else if shared { print("The shareable report is ready in the chosen output folder.") }
    else { print(destination.appendingPathComponent("report.html").path) }
    if candidate != nil && !shared { print("After reviewing this scan: machunt baseline accept --scan " + id) }
    if openReport && !NSWorkspace.shared.open(destination.appendingPathComponent("report.html")) {
        throw MacHuntError("The report was saved. Open report.html in your browser.")
    }
}

do { try run(Array(CommandLine.arguments.dropFirst())) }
catch { FileHandle.standardError.write(Data(("machunt: " + error.localizedDescription + "\n").utf8)); exit(2) }
