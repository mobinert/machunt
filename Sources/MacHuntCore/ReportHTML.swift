import Foundation

/// Generates an offline document. All collected strings enter HTML as escaped text.
public enum ReportHTML {
    public static func render(_ report: ScanReport) -> String {
        let findings = report.findings.enumerated().sorted { lhs, rhs in
            let left = lhs.element.severity.rank, right = rhs.element.severity.rank
            return left == right ? lhs.offset < rhs.offset : left > right
        }.map(\.element)
        let complete = report.modules.filter { $0.status == .complete }.count
        let kind = report.isSample ? "Sample report" : report.isShared ? "Shareable report" : "Local report"
        let count = findings.count
        let heading = count == 0 ? "Scan results" : "What needs your attention?"
        var intro = "\(count) \(count == 1 ? "finding" : "findings")"
        if count > 3 { intro += " · The three highest priorities appear first." }
        let priority = findings.prefix(3).enumerated().map {
            finding($0.element, index: $0.offset, modules: report.modules)
        }.joined()
        let remaining = findings.dropFirst(3).enumerated().map {
            finding($0.element, index: $0.offset + 3, modules: report.modules)
        }.joined()
        let rest = remaining.isEmpty ? "" : """
        <details class="more"><summary>Show \(count - 3) more \(count == 4 ? "finding" : "findings")</summary>\(remaining)</details>
        """
        let empty = count == 0 ? "<p class=\"empty\">No findings were recorded. Check the coverage below to see which sources MacHunt could read.</p>" : ""
        let sample = report.isSample ? "<p class=\"notice\">This example uses fictional software and two sample scans.</p>" : ""
        let coverage = report.modules.enumerated().map { module($0.element, index: $0.offset) }.joined()
        let counts = "\(complete) of \(report.modules.count) checks complete"
        return """
        <!doctype html>
        <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
        <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
        <meta name="color-scheme" content="light"><title>MacHunt · \(kind)</title><style>\(css)</style></head>
        <body><a class="skip" href="#main">Skip to findings</a><header><div class="wrap bar">
        <b class="brand"><i class="mark" aria-hidden="true"></i> MacHunt</b><nav aria-label="Report"><a href="#main">Findings</a><a href="#coverage">Scan coverage</a></nav></div></header>
        <main id="main" class="wrap"><section class="intro"><div class="meta"><span>\(kind)</span><span>\(escape(report.scannedAt))</span></div>
        <h1>\(heading)</h1><p class="totals">\(intro) <span aria-hidden="true"> / </span> <a href="#coverage">\(counts)</a></p>\(sample)</section>
        <section class="findings" aria-label="Prioritized findings">\(priority)\(rest)\(empty)</section>
        <section id="coverage"><h2>Scan coverage</h2>
        <p>\(counts). Expand a check to see what it observed or why a source was unavailable.</p>
        \(coverage.isEmpty ? "<p>No checks produced a coverage record.</p>" : coverage)</section></main>
        <footer class="wrap">MacHunt · \(kind)</footer></body></html>
        """
    }

    private static func finding(_ item: Finding, index: Int, modules: [CollectionResult]) -> String {
        let moduleName = modules.first(where: { $0.module == item.module })?.title ?? item.module
        let comparison = compare(item.evidence, index: index)
        let fields = item.evidence.filter { comparison.isEmpty || !comparisonKeys.contains($0.key) }
        let confirm = item.guidance.isEmpty ? "" : """
        <div class="verify"><strong>How to check</strong><p>\(escape(item.guidance))</p></div>
        """
        let evidence = fields.isEmpty ? "" : """
        <details class="evidence"><summary>View evidence</summary>\(values(fields))</details>
        """
        return """
        <article id="finding-\(index)" class="card">
        <div class="tags"><span class="severity \(item.severity.rawValue)">\(item.severity.rawValue.capitalized) priority</span>
        <span>\(escape(moduleName))</span></div><h2>\(escape(item.title))</h2><p class="explanation">\(escape(item.explanation))</p>
        \(comparison)\(confirm)\(evidence)
        <div class="source">\(escape(item.id)) · \(item.confidence.rawValue.capitalized) confidence</div></article>
        """
    }

    private static let comparisonKeys = ["oldTarget", "newTarget", "oldTeam", "newTeam"]

    private static func compare(_ evidence: [String: String], index: Int) -> String {
        guard let old = evidence["oldTarget"], let new = evidence["newTarget"] else { return "" }
        let group = "snapshot-\(index)"
        func panel(_ target: String, team: String?, key: String) -> String {
            """
            <div class="panel \(key)"><dl><dt>Program started</dt><dd><code>\(escape(target))</code></dd>
            <dt>Publisher team ID</dt><dd><code>\(escape(team ?? "Unavailable"))</code></dd></dl></div>
            """
        }
        return """
        <fieldset class="compare"><legend>Compare this item</legend>
        <input type="radio" name="\(group)" id="\(group)-before" class="before-choice">
        <label for="\(group)-before">Previous scan</label>
        <input type="radio" name="\(group)" id="\(group)-after" class="after-choice" checked>
        <label for="\(group)-after">Current scan</label>
        \(panel(old, team: evidence["oldTeam"], key: "before"))\(panel(new, team: evidence["newTeam"], key: "after"))
        </fieldset>
        """
    }

    private static func module(_ result: CollectionResult, index: Int) -> String {
        let count = result.observations.count
        let details = result.observations.map { observation in
            """
            <li><strong>\(escape(observation.label))</strong>
            \(observation.fields.isEmpty ? "" : values(observation.fields))</li>
            """
        }.joined()
        let observations = details.isEmpty ? "<p>No observations recorded.</p>" : "<ul class=\"records\">\(details)</ul>"
        let note = result.note.isEmpty ? "" : "<p>\(escape(result.note))</p>"
        return """
        <details class="module" id="module-\(index)"><summary><span>\(escape(result.title))</span>
        <span class="status \(result.status.rawValue)">\(result.status.rawValue.capitalized)</span></summary>
        <div class="body">\(note)<p class="source">\(count) \(count == 1 ? "observation" : "observations")</p>\(observations)</div></details>
        """
    }

    private static func values(_ dictionary: [String: String]) -> String {
        let pairs = dictionary.keys.sorted().map { key in
            "<dt>\(escape(key))</dt><dd><code>\(escape(dictionary[key] ?? ""))</code></dd>"
        }.joined()
        return "<dl>\(pairs)</dl>"
    }

    private static func escape(_ value: String) -> String {
        var out = ""
        for scalar in value.unicodeScalars {
            switch scalar {
            case "&": out += "&amp;"
            case "<": out += "&lt;"
            case ">": out += "&gt;"
            case "\"": out += "&quot;"
            case "'": out += "&#39;"
            default:
                if scalar.properties.generalCategory == .format ||
                    (scalar.properties.generalCategory == .control && scalar != "\n" && scalar != "\t") {
                    out += "U+" + String(scalar.value, radix: 16, uppercase: true)
                } else { out.unicodeScalars.append(scalar) }
            }
        }
        return out
    }

    private static let css = """
    :root{color-scheme:light;--ink:#1d2d27;--sub:#4f6159;--line:#c9d0c5;--green:#1a513f;--paper:#f4f5ef;--serif:Georgia,'Times New Roman',serif;--mono:ui-monospace,'SFMono-Regular',Menlo,monospace}
    *{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 'DM Sans','Helvetica Neue',Arial,sans-serif}
    .wrap{max-width:960px;margin:auto;padding-inline:clamp(18px,5vw,64px)}header{background:#15392e;color:#fff}.bar{display:flex;align-items:center;justify-content:space-between;min-height:60px;gap:12px}
    .brand{font-size:21px;letter-spacing:-.05em;display:inline-flex;align-items:center;gap:10px}.mark{width:20px;height:20px;border:2px solid #b2e0b8;border-radius:50%;display:inline-block;position:relative}
    .mark:before{content:'';position:absolute;inset:4px;border:1px solid #b2e0b8;border-radius:50%}.mark:after{content:'';position:absolute;bottom:-4px;right:-4px;background:#b2e0b8;width:8px;height:2px;transform:rotate(45deg)}
    nav{display:flex;gap:18px;font-size:.87rem}nav a{color:#e5f1df;text-underline-offset:4px}a{color:var(--green)}a:focus-visible,summary:focus-visible,.compare input:focus-visible+label{outline:3px solid #936413;outline-offset:4px}
    .skip{position:absolute;left:-200vw;top:0;background:white;padding:10px;z-index:2}.skip:focus{left:0}
    .intro{padding:clamp(34px,6vw,64px) 0 22px}.meta,.tags,.source,.status,legend{font-size:.78rem}.meta,.tags{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.meta{font-family:var(--mono);color:var(--sub)}.meta span:first-child{font-weight:bold;color:var(--green)}
    h1,h2{font-family:var(--serif);font-weight:normal;letter-spacing:-.04em;line-height:1.1}h1{font-size:clamp(2.5rem,6vw,4rem);max-width:18ch;margin:.28em 0 .24em}
    h2{font-size:clamp(1.6rem,3.8vw,2.3rem);margin:.5em 0}.totals{margin:0;font-weight:600}.totals span{color:#87978d;margin:0 .3em}.notice,.source,.tags{color:var(--sub)}.notice{font-size:.88rem;margin:.7em 0 0}
    .card{border:1px solid var(--line);background:#fffef9;border-radius:14px;margin:0 0 16px;padding:clamp(18px,3.7vw,34px)}.severity,.status{display:inline-block;font-weight:700}.severity{border-radius:3px;padding:3px 8px}
    .high,.critical{background:#f8d9ca;color:#782f14}.medium{background:#f9eac0;color:#674d0b}.low,.info{background:#e1ebe2;color:#34513c}
    .explanation,.verify p{margin:0;max-width:70ch;overflow-wrap:anywhere}.explanation{color:#394a40}.verify{margin:18px 0 0;border-left:3px solid #33835c;padding:2px 0 2px 13px}.verify strong{color:var(--green)}
    .evidence{margin-top:16px}.source{font-family:var(--mono);margin-top:14px;overflow-wrap:anywhere}.compare{background:#edf1e9;padding:10px 16px 14px;margin:20px 0 0;border:1px solid #b9c6b7;border-radius:7px;min-width:0}
    legend{padding:0 6px;font-weight:700}.compare input{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}.compare label{display:inline-block;background:#fffef9;border:1px solid #9baaa0;border-radius:4px;padding:4px 9px;margin:2px 4px 8px 0;cursor:pointer;font-weight:600;font-size:.8rem}
    .compare input:checked+label{background:var(--green);border-color:var(--green);color:white}.panel{display:none}.before-choice:checked~.before,.after-choice:checked~.after{display:block}
    dl{display:grid;grid-template-columns:minmax(110px,1fr) minmax(0,3fr);gap:4px 14px;margin:9px 0 1px;font-size:.88rem}dt{color:var(--sub);overflow-wrap:anywhere}dd{margin:0;overflow-wrap:anywhere}code{font-family:var(--mono);font-size:.9em;white-space:pre-wrap}
    summary{cursor:pointer;font-weight:650;overflow-wrap:anywhere}.more>summary{padding:12px 0}.empty{padding:18px;border-left:3px solid var(--green);background:#e6ede1}
    #coverage{margin-top:42px;padding-bottom:34px}#coverage>p{color:var(--sub);margin:.4em 0 1.2em}.module{border-top:1px solid var(--line);padding:12px 1px}.module summary>span:first-child{margin-right:12px}
    .status{float:right;color:var(--sub);border-radius:4px;padding:2px 6px}.complete{color:#24523b;background:#e2eddf}.partial,.unavailable{background:#f4e6c7;color:#674b19}.body{padding:0 12px;overflow-wrap:anywhere}.records{padding-left:18px}.records li{margin:.7em 0}
    footer{border-top:1px solid var(--line);padding-top:16px;padding-bottom:22px;color:var(--sub);font-size:.8rem}
    @media(max-width:520px){.bar{min-height:54px}nav{gap:10px}.meta{gap:6px}dl{grid-template-columns:1fr;gap:0}dd+dt{margin-top:5px}.status{float:none}.totals{font-size:.92rem}}
    @media print{header{color:#111;background:white}nav,.skip,.compare input,.compare label{display:none}.card{break-inside:avoid}.compare .panel{display:block}.panel.before:before{content:'Previous scan'}.panel.after:before{content:'Current scan'}.source{font-size:9pt}}
    """
}
