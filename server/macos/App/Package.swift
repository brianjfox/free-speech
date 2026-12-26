// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FreeSpeechServer",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(path: "../../../clients/apple/FreeSpeechControl")
    ],
    targets: [
        // What the application knows and does, apart from what it shows.
        .target(name: "ServerCore", dependencies: ["FreeSpeechControl"]),
        .executableTarget(name: "FreeSpeechServer", dependencies: ["ServerCore", "FreeSpeechControl"]),
        .testTarget(name: "ServerCoreTests", dependencies: ["ServerCore", "FreeSpeechControl"]),
    ]
)
