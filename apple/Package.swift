// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "CommanderApple",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [
        .library(name: "CommanderApple", targets: ["CommanderApple"]),
        .executable(name: "CommanderMac", targets: ["CommanderMac"])
    ],
    targets: [
        .target(name: "CommanderApple"),
        .executableTarget(name: "CommanderMac", dependencies: ["CommanderApple"]),
        .testTarget(name: "CommanderAppleTests", dependencies: ["CommanderApple"])
    ]
)
