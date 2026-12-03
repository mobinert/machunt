# MacHunt

MacHunt is free and open source under the [MIT License](LICENSE). Anyone can download it from this public repository without a GitHub account.

MacHunt helps you review what runs on your Mac, which apps have private access, and what changed since your last review. Run a local scan as your normal user and open the report in your browser. It starts with up to three findings, gives each a reason and a place to check it, and lists the sources it could read.

**[Try the sample report](https://mobinert.github.io/machunt/demo/report.html)** · [Watch the one-minute walkthrough](https://mobinert.github.io/machunt/demo/walkthrough.mp4) · [Release downloads](https://github.com/mobinert/machunt/releases)

The example uses two fictional snapshots. A helper keeps its startup entry and changes which program it opens. Select each scan in the report to compare the executable and publisher. Trying the example requires no installation or access to your Mac.

## Run the stable scanner

[Download the standalone MacHunt 2.0.0 script](https://github.com/mobinert/machunt/releases/download/v2.0.0/machunt.sh). Open Terminal in the folder where you saved it and run the following command with the Bash included on your Mac.

```sh
/bin/bash ./machunt.sh --html --no-desktop
```

Open the generated HTML report in that folder. The [v2 release](https://github.com/mobinert/machunt/releases/tag/v2.0.0) documents this version.

## Try the native release candidate

The sample above shows **MacHunt 3.0 RC1**, which runs on macOS 15 and later. [Download its source archive directly from GitHub](https://github.com/mobinert/machunt/releases/download/v3.0.0-rc.1/machunt-3.0.0-rc.1.tar.gz) and double-click the archive to unpack it. Building requires Apple’s free Command Line Tools. If you need them, run `xcode-select --install` and finish the installation first.

Run these commands in Terminal from the extracted folder.

```sh
swift build -c release
.build/release/machunt check --open
```

Homebrew users can install and run the same candidate with these commands.

```sh
brew install mobinert/tap/machunt
machunt check --open
```

An ordinary scan saves HTML, JSON and text together in a private folder in the current directory. Choose a new folder with `--output`. The scanner uses local reads and offline signature checks. When a source needs a permission you have not granted, its coverage entry explains the gap. You can use the rest of the report.

| Task | Command |
| --- | --- |
| Explore the fictional example offline | `machunt demo --open` |
| Run the standard checks | `machunt check --open` |
| Include recent system-log checks | `machunt check --deep --open` |
| Accept a scan after reviewing it | `machunt baseline accept --scan ID` |
| Preview a report for sharing | `machunt check --redact --open` |
| Select a new output folder | `machunt check --output my-scan` |

## Read the findings

Start with the first finding, read why it was raised, and use the suggested setting or source to verify it. Expand the remaining findings or individual checks for more evidence. An unexpected item can have an ordinary explanation, such as a recent app update. Coverage records complete, partial, and unavailable reads independently of severity.

The first scan inventories the current Mac. After you review it, copy the acceptance command printed by the scanner. Later scans compare the target, verified signing team, and available file hash of saved startup entries. A receipt identifies a package that claims a path. It cannot prove which process last wrote the file. App entitlements describe declared capabilities; the privacy-permissions check separately reports readable macOS grants.

The native engine has 28 modules. They cover defenses and updates, automatic startup, scheduled tasks, profiles, system and browser extensions, processes, network settings and connections, file permissions and recent changes, shell startup, known indicators, privacy grants, downloaded apps, baseline comparisons, accounts, SSH trust, local network neighbors, startup environment, trusted certificates, recent system events, installer receipts, privileged helpers, app entitlements and browser companion programs.

## Privacy and local state

Detailed reports can include local paths, identifiers and system configuration. The shareable export uses a fixed list of module names, coverage states, severities and confidence levels. It omits observation values, raw evidence and identifying text. Open the preview before sharing it. Scanning sends no reports to a server.

Reviewed comparison fields are kept privately under `~/Library/Application Support/MacHunt`. Use `MACHUNT_STATE_DIR` to select a separate store for a disposable test or a different scan context. A scan saves a candidate, and explicit acceptance updates the baseline. A failed or stale scan cannot replace a newer accepted baseline.

## Compatibility and testing

The native CLI accepts `--html`, `--json`, `--deep`, `--redact` and `--no-desktop`. It always writes the three formats together. The JSON includes the legacy summary fields and versioned evidence. The original [v2 standalone Bash scanner](https://github.com/mobinert/machunt/releases/tag/v2.0.0) remains available for older Macs or installations without build tools. Its path-only baseline does not contain the identity evidence needed for a v3 comparison. Start with a fresh native scan.

Run the XCTest suite with `swift test` on a Mac with full Xcode installed. The public workflow runs synthetic collector cases and a release-binary smoke scan on Intel and Apple Silicon. Check the individual job for the OS version and test results. [Mac test runs](https://github.com/mobinert/machunt/actions/workflows/native.yml)

If you try the sample for the first time, [share your experience](https://github.com/mobinert/machunt/issues/new?template=first-use.yml). Use only the fictional example in public feedback.

## 🔗 More tools by the author

| Tool | Platform | What it does |
|------|----------|--------------|
| [**HORUS**](https://github.com/mobinert/HORUS) | Windows | IOC enrichment + PE static analysis in one zero-dependency exe |
| [**ssh-fortress**](https://github.com/mobinert/ssh-fortress) | Linux | SSH hardening, brute-force protection & SIEM integration |

---

## 📄 License

[MIT](LICENSE) © 2026 **Mobin Erteghaie**

<div align="center">
<sub>Built for defenders. Use only on systems you own or are authorized to assess.</sub>
</div>
