// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "MacHunt",
    platforms: [.macOS("15.0")],
    products: [
        .executable(name: "machunt", targets: ["machunt"]),
        .executable(name: "MacHuntApp", targets: ["MacHuntApp"])
    ],
    targets: [
        .target(name: "MacHuntCore"),
        .executableTarget(name: "machunt", dependencies: ["MacHuntCore"]),
        .executableTarget(name: "MacHuntApp", dependencies: ["MacHuntCore"]),
        .testTarget(name: "MacHuntCoreTests", dependencies: ["MacHuntCore"])
    ]
)
