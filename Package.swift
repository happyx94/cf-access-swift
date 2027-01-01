// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "cf-access-swift",
    platforms: [.macOS(.v13), .iOS(.v16), .tvOS(.v16), .watchOS(.v9), .visionOS(.v1)],
    products: [
        .library(name: "CFAccess", targets: ["CFAccess"]),
    ],
    targets: [
        .target(name: "CFAccess"),
        .testTarget(name: "CFAccessTests", dependencies: ["CFAccess"]),
    ],
    swiftLanguageModes: [.v6]
)
