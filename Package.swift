// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AgentKeyVault",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "VaultCore"),
        .executableTarget(name: "akv", dependencies: ["VaultCore"]),
        .executableTarget(name: "AgentKeyVault", dependencies: ["VaultCore"]),
        .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore"]),
    ],
    swiftLanguageModes: [.v5]
)
