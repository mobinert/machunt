import AppKit
import MacHuntCore
import SwiftUI

@MainActor
final class ScanSession: ObservableObject {
    enum Page { case scan, findings, coverage }
    enum Work { case scan, sample, accepting }

    @Published var page: Page = .scan
    @Published var limited = true
    @Published var deep = false
    @Published private(set) var busy: Work?
    @Published private(set) var cancelling = false
    @Published private(set) var report: LocalReport?
    @Published private(set) var accepted = false
    @Published var message: String?
    private var active: LocalJob?

    static let reportsFolder = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/MacHunt/Reports", isDirectory: true)

    func start(_ type: ScanType) {
        guard active == nil else { return }
        let workspace = Self.reportsFolder.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let destination = workspace.appendingPathComponent("Report", isDirectory: true)
        let redact = type == .local && limited
        let extended = type == .local && deep
        let job = LocalJob()
        active = job
        busy = type == .sample ? .sample : .scan
        page = .scan
        cancelling = false
        message = nil
        Task {
            let outcome: Result<LocalReport, Error> = await Task.detached(priority: .userInitiated) {
                do {
                    try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true,
                                                            attributes: [.posixPermissions: 0o700])
                    let report = try job.scan(type, destination: destination, limited: redact, deep: extended)
                    return .success(report)
                } catch {
                    // This unique workspace belongs only to the invocation that just failed.
                    try? FileManager.default.removeItem(at: workspace)
                    return .failure(error)
                }
            }.value
            guard active === job else { return }
            if !job.isCancelled {
                switch outcome {
                case let .success(result):
                    report = result
                    accepted = false
                    page = .findings
                case let .failure(error):
                    message = (error as? LocalError)?.errorDescription ?? "MacHunt could not save the report in Application Support."
                }
            }
            self.finish()
        }
    }

    func cancel() {
        guard busy == .scan || busy == .sample else { return }
        cancelling = true
        active?.cancel()
    }

    func stopForQuit() { active?.cancel() }

    func acceptBaseline() {
        guard active == nil, let scanID = report?.scanID, !accepted else { return }
        let job = LocalJob()
        active = job
        busy = .accepting
        message = nil
        Task {
            let success = await Task.detached(priority: .userInitiated) {
                do { try job.execute(["baseline", "accept", "--scan", scanID.uuidString]); return true }
                catch { return false }
            }.value
            guard active === job else { return }
            if success { accepted = true }
            else { message = "This scan could not become the baseline. Run a fresh full-detail scan and review it first." }
            self.finish()
        }
    }

    func openHTML() {
        guard let url = report?.html else { return }
        if !FileManager.default.isReadableFile(atPath: url.path) || !NSWorkspace.shared.open(url) {
            message = "The report could not be opened. Use Show in Finder to locate the saved files."
        }
    }

    func reveal() {
        guard let directory = report?.directory else { return }
        if FileManager.default.fileExists(atPath: directory.path) {
            NSWorkspace.shared.activateFileViewerSelecting([directory])
        } else { message = "This report folder has been moved or deleted." }
    }

    private func finish() {
        busy = nil
        active = nil
        cancelling = false
    }
}
