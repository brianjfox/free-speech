// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FreeSpeech",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(path: "../../apple/FreeSpeechControl")
    ],
    targets: [
        // What the application knows and does, apart from what it shows.
        .target(name: "ClientCore", dependencies: ["FreeSpeechControl"]),
        .executableTarget(name: "FreeSpeech", dependencies: ["ClientCore", "FreeSpeechControl"]),
        .testTarget(name: "ClientCoreTests", dependencies: ["ClientCore", "FreeSpeechControl"]),
    ]
)
