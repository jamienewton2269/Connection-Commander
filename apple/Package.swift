// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "CommanderApple",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "CommanderApple", targets: ["CommanderApple"])],
    targets: [
        .target(name: "CommanderApple"),
        .testTarget(name: "CommanderAppleTests", dependencies: ["CommanderApple"])
    ]
)
