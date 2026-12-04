import AppKit
import Darwin
import SwiftUI

@main
enum MacHuntEntry {
    @MainActor static func main() {
        let arguments = Array(CommandLine.arguments.dropFirst())
        if arguments.first == "--smoke-demo" {
            guard arguments.count == 2 else { exit(2) }
            do {
                try LocalJob.verifyDemo(at: URL(fileURLWithPath: arguments[1], isDirectory: true))
                print("Verified the bundled scanner and graphical report model.")
                return
            } catch {
                FileHandle.standardError.write(Data("The bundled example could not be verified.\n".utf8))
                exit(1)
            }
        }
        MacHuntDesktop.main()
    }
}

private final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

private struct MacHuntDesktop: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var session = ScanSession()

    var body: some Scene {
        Window("MacHunt", id: "main") {
            Dashboard(session: session)
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
                    session.stopForQuit()
                }
                .onDisappear { session.stopForQuit() }
        }
        .defaultSize(width: 970, height: 680)
        .windowResizability(.contentMinSize)
    }
}
