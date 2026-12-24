// swift-tools-version: 6.0
import PackageDescription

// The Rust core (crates/sshkm-mobile) for Swift. Both the library and
// Sources/SshkmCore/SshkmCore.swift are built by ../scripts/build-core.sh and
// aren't in the repository: run it before opening the project.
let package = Package(
    name: "SshkmCore",
    platforms: [.iOS(.v18)],
    products: [
        .library(name: "SshkmCore", targets: ["SshkmCore"])
    ],
    targets: [
        .binaryTarget(name: "SshkmCoreFFI", path: "SshkmCoreFFI.xcframework"),
        .target(
            name: "SshkmCore",
            dependencies: ["SshkmCoreFFI"],
            // UniFFI 0.32's code for async callbacks isn't Swift 6 yet; the
            // app itself is.
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
