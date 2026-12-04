import SwiftUI
import MacHuntCore

enum Theme {
    static let pine = Color(red: 0.055, green: 0.19, blue: 0.15)
    static let mint = Color(red: 0.72, green: 0.91, blue: 0.74)
    static let moss = Color(red: 0.16, green: 0.42, blue: 0.27)
}

struct Dashboard: View {
    @ObservedObject var session: ScanSession

    var body: some View {
        HStack(spacing: 0) {
            sidebar
            Divider()
            Group {
                switch session.page {
                case .scan: ScanSetup(session: session)
                case .findings:
                    if let report = session.report { FindingsView(report: report, session: session) }
                case .coverage:
                    if let report = session.report { CoverageView(report: report) }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .frame(minWidth: 740, minHeight: 530)
        .background(Color(nsColor: .windowBackgroundColor))
        .alert("MacHunt", isPresented: Binding(get: { session.message != nil }, set: { if !$0 { session.message = nil } })) {
            Button("OK") { session.message = nil }
        } message: { Text(verbatim: session.message ?? "") }
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Image(systemName: "scope").font(.system(size: 24, weight: .medium)).foregroundStyle(Theme.mint)
                Text("MacHunt").font(.system(size: 21, weight: .semibold, design: .rounded))
            }.padding(.bottom, 30)
            nav("Scan", icon: "viewfinder", page: .scan)
            nav("Findings", icon: "list.bullet.rectangle", page: .findings)
            nav("Coverage", icon: "checklist", page: .coverage)
            Spacer()
            if session.report != nil {
                Button(action: session.reveal) {
                    Label("Show in Finder", systemImage: "folder")
                }.buttonStyle(.plain).padding(.bottom, 10)
            }
            Divider().overlay(.white.opacity(0.22))
            Label("On this Mac", systemImage: "lock").font(.callout).foregroundStyle(Theme.mint)
                .padding(.top, 8)
        }
        .padding(.horizontal, 15).padding(.vertical, 24)
        .frame(width: 164, alignment: .leading).foregroundStyle(.white)
        .background(Theme.pine)
    }

    private func nav(_ label: String, icon: String, page: ScanSession.Page) -> some View {
        let selected = session.page == page
        let enabled = page == .scan || session.report != nil
        return Button { session.page = page } label: {
            Label(label, systemImage: icon)
                .font(.system(size: 14, weight: selected ? .semibold : .regular))
                .frame(maxWidth: .infinity, alignment: .leading).padding(10)
                .contentShape(Rectangle())
                .background(.white.opacity(selected ? 0.16 : 0), in: RoundedRectangle(cornerRadius: 8))
        }.buttonStyle(.plain).disabled(!enabled).opacity(enabled ? 1 : 0.5)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

struct PageHeading: View {
    let title: String
    let description: String
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.system(size: 34, weight: .medium, design: .serif))
                .accessibilityAddTraits(.isHeader)
            Text(description).font(.body).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct ScanSetup: View {
    @ObservedObject var session: ScanSession
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                PageHeading(title: "Scan this Mac", description: "Review startup items, app permissions and changes since your last accepted scan.")
                HStack(alignment: .center, spacing: 18) {
                    Image(systemName: "macwindow.on.rectangle")
                        .font(.system(size: 38, weight: .light)).foregroundStyle(Theme.mint).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Local security scan").font(.title3.weight(.semibold))
                        Text("Checks run as your current user. Reports stay in MacHunt’s folder on this Mac.")
                            .foregroundStyle(Theme.mint).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 0)
                }.padding(21).frame(maxWidth: .infinity, alignment: .leading)
                    .foregroundStyle(.white).background(Theme.pine, in: RoundedRectangle(cornerRadius: 12))
                VStack(alignment: .leading, spacing: 10) {
                    Text("Report detail").font(.headline)
                    Picker("Report detail", selection: $session.limited) {
                        Text("Limited details").tag(true)
                        Text("Full details").tag(false)
                    }.labelsHidden().pickerStyle(.segmented)
                    Text(session.limited
                         ? "Keeps check names, severity and coverage. Local paths and evidence are left out of the exported report."
                         : "Includes local paths, software identities and evidence. Review it privately before sharing any part of it.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    if !session.limited {
                        Text("After you review a full scan, you can use it as the baseline for future comparisons.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }.disabled(session.busy != nil)
                Toggle(isOn: $session.deep) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Include recent system events")
                        Text("Adds a time-limited check of the system log.").font(.caption).foregroundStyle(.secondary)
                    }
                }.disabled(session.busy != nil)
                Divider()
                if session.busy == .scan || session.busy == .sample {
                    HStack(spacing: 12) {
                        ProgressView().controlSize(.small)
                        Text(session.cancelling ? "Stopping the scan…" : session.busy == .sample ? "Opening the example…" : "Checking this Mac…")
                        Spacer()
                        Button("Cancel", action: session.cancel).disabled(session.cancelling)
                    }.accessibilityElement(children: .contain)
                } else {
                    HStack(spacing: 12) {
                        Button { session.start(.local) } label: { Label("Start scan", systemImage: "viewfinder") }
                            .buttonStyle(.borderedProminent).tint(Theme.moss).controlSize(.large)
                        Button("Explore example") { session.start(.sample) }.controlSize(.large)
                    }.disabled(session.busy != nil)
                    Text("The example uses fictional software and never reads this Mac’s settings.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }.padding(30).frame(maxWidth: 850, alignment: .leading)
        }
    }
}

struct Panel<Content: View>: View {
    @ViewBuilder let content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 12) { content }
            .padding(17).frame(maxWidth: .infinity, alignment: .leading)
            .background(.background, in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.secondary.opacity(0.23), lineWidth: 1))
    }
}
