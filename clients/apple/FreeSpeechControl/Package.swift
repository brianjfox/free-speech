// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FreeSpeechControl",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "FreeSpeechControl", targets: ["FreeSpeechControl"])
    ],
    targets: [
        .target(name: "FreeSpeechControl"),
        .testTarget(name: "FreeSpeechControlTests", dependencies: ["FreeSpeechControl"]),
    ]
)
