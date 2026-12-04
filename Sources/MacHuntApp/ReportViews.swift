import MacHuntCore
import SwiftUI

// Select SwiftUI's property wrapper on both Xcode and standalone Command Line Tools.
private typealias ViewState<Value> = SwiftUI.State<Value>

struct FindingsView: View {
    let report: LocalReport
    @ObservedObject var session: ScanSession
    @ViewState private var confirmBaseline = false
    @ViewState private var showAll = false

    var body: some View {
        let findings = report.scan.findings
        let complete = report.scan.modules.filter { $0.status == .complete }.count
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                PageHeading(title: report.scan.isSample ? "Example findings" : "Your findings",
                            description: report.scan.isSample ? "Two fictional scans show how a familiar login helper can change." :
                                report.scan.isShared ? "This limited report includes severity and coverage. Run a full-detail scan to review private evidence." :
                                "Review each finding and its evidence before accepting this scan as a baseline.")
                HStack(spacing: 12) {
                    Label(findings.count == 1 ? "1 finding" : "\(findings.count) findings", systemImage: "list.bullet.rectangle")
                    Divider().frame(height: 14)
                    Button("\(complete) of \(report.scan.modules.count) checks complete") { session.page = .coverage }
                        .buttonStyle(.link)
                }.font(.callout)
                if findings.isEmpty {
                    Panel {
                        Label("No findings recorded", systemImage: "checkmark.circle")
                            .font(.headline)
                        Text("Open Coverage to see which sources MacHunt could read.").foregroundStyle(.secondary)
                    }
                } else {
                    ForEach(Array((showAll ? findings[...] : findings.prefix(3)).enumerated()), id: \.offset) { _, item in
                        FindingCard(item: item)
                    }
                    if findings.count > 3 {
                        Button(showAll ? "Show top three" : "Show all \(findings.count) findings") { showAll.toggle() }
                    }
                }
                HStack {
                    Button(action: session.openHTML) { Label("Open HTML report", systemImage: "doc.richtext") }
                    if report.scanID != nil {
                        Button(session.accepted ? "Baseline accepted" : "Accept reviewed baseline") { confirmBaseline = true }
                            .disabled(session.accepted || session.busy != nil)
                    }
                }.controlSize(.large)
            }.padding(30).frame(maxWidth: 850, alignment: .leading)
        }
        .onChange(of: report.directory) { _, _ in showAll = false }
        .confirmationDialog("Use this scan for future comparisons?", isPresented: $confirmBaseline) {
            Button("Accept this baseline", action: session.acceptBaseline)
            Button("Cancel", role: .cancel) {}
        } message: { Text("After acceptance, MacHunt will compare future scans against this reviewed snapshot.") }
    }
}

private struct FindingCard: View {
    let item: Finding
    @ViewState private var expanded = false

    var body: some View {
        Panel {
            HStack(spacing: 8) {
                Circle().fill(severityColor).frame(width: 8, height: 8).accessibilityHidden(true)
                Text(item.severity.rawValue.capitalized + " priority").font(.callout.weight(.semibold))
                Text("·").foregroundStyle(.tertiary)
                Text(item.confidence.rawValue.capitalized + " confidence").foregroundStyle(.secondary).font(.callout)
            }
            Text(verbatim: item.title).font(.title3.weight(.semibold)).accessibilityAddTraits(.isHeader)
            if !item.explanation.isEmpty { Text(verbatim: item.explanation).foregroundStyle(.secondary) }
            if !item.guidance.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("How to check").font(.subheadline.weight(.semibold))
                    Text(verbatim: item.guidance).textSelection(.enabled)
                }
            }
            if !item.evidence.isEmpty {
                Divider()
                DisclosureGroup("Evidence", isExpanded: $expanded) {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(item.evidence.keys.sorted(), id: \.self) { key in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(evidenceLabel(key)).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                                Text(verbatim: item.evidence[key] ?? "").font(.system(.callout, design: .monospaced))
                                    .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }.padding(.top, 8).frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    private var severityColor: Color {
        switch item.severity {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .yellow
        case .low: return .blue
        case .info: return .secondary
        }
    }

    private func evidenceLabel(_ key: String) -> String {
        let names = ["oldTarget": "Previous program", "newTarget": "Current program", "oldTeam": "Previous signing team",
                     "newTeam": "Current signing team", "oldHash": "Previous SHA-256", "newHash": "Current SHA-256",
                     "oldSigning": "Previous signature", "newSigning": "Current signature", "receipt": "Installer receipt",
                     "source": "Observed source"]
        return names[key] ?? key
    }
}

struct CoverageView: View {
    let report: LocalReport
    @ViewState private var match = ""
    @ViewState private var gapsOnly = false

    var body: some View {
        let visible = report.scan.modules.filter { module in
            (!gapsOnly || module.status != .complete) && (match.isEmpty || module.title.localizedCaseInsensitiveContains(match))
        }
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                PageHeading(title: "Check coverage", description: "See what the scanner could read and where it had limited access.")
                HStack(spacing: 14) {
                    TextField("Find a check", text: $match).textFieldStyle(.roundedBorder).frame(maxWidth: 290)
                    Toggle("Only gaps", isOn: $gapsOnly).toggleStyle(.checkbox)
                }
                if visible.isEmpty { Text("No checks match these filters.").foregroundStyle(.secondary) }
                ForEach(visible, id: \.module) { module in
                    CoverageCard(module: module)
                }
            }.padding(30).frame(maxWidth: 850, alignment: .leading)
        }
    }
}

private struct CoverageCard: View {
    let module: CollectionResult
    var body: some View {
        Panel {
            DisclosureGroup {
                VStack(alignment: .leading, spacing: 10) {
                    if !module.note.isEmpty { Text(verbatim: module.note) }
                    if !module.observations.isEmpty {
                        Text("\(module.observations.count) recorded observations").font(.callout).foregroundStyle(.secondary)
                        ForEach(Array(module.observations.prefix(8).enumerated()), id: \.offset) { _, observation in
                            Text(verbatim: observation.label).font(.callout).textSelection(.enabled)
                        }
                        if module.observations.count > 8 { Text("Open the full HTML report for the remaining observations.").font(.caption) }
                    } else if module.note.isEmpty {
                        Text(module.status == .complete ? "The check completed. No observation details appear in this report." :
                                "The source was only partly accessible or unavailable.").foregroundStyle(.secondary)
                    }
                }.padding(.top, 7).frame(maxWidth: .infinity, alignment: .leading)
            } label: {
                HStack {
                    Text(verbatim: module.title).font(.headline)
                    Spacer()
                    Text(module.status.rawValue.capitalized).font(.callout)
                        .foregroundStyle(module.status == .complete ? Color.secondary : Color.orange)
                }
            }
        }
    }
}
