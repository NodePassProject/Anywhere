// swift-tools-version: 6.4

import PackageDescription

let sharedSettings: [SwiftSetting] = [
    .enableUpcomingFeature("MemberImportVisibility"),
    .enableUpcomingFeature("InferIsolatedConformances"),
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
]

let package = Package(
    name: "AnywhereKit",
    defaultLocalization: "en",
    platforms: [
        .iOS(.v18),
        .macOS(.v15),
        .tvOS(.v18),
    ],
    products: [
        .library(name: "AnywhereCore", targets: ["AnywhereCore"]),
        .library(name: "AnywhereEngine", targets: ["AnywhereEngine"]),
        .library(name: "AnywhereData", targets: ["AnywhereData"]),
    ],
    dependencies: [
        .package(path: "../AnywhereIP"),
        .package(path: "../AnywhereQUIC"),
        .package(path: "../BLAKE"),
        .package(path: "../YAML"),
        .package(url: "https://github.com/hiDandelion/AnywhereRules.git", branch: "main"),
    ],
    targets: [
        .target(
            name: "AnywhereCore",
            dependencies: [
                .product(name: "AnywhereQUIC", package: "AnywhereQUIC"),
                .product(name: "BLAKE", package: "BLAKE"),
            ],
            resources: [.process("Resources")],
            swiftSettings: sharedSettings + [.defaultIsolation(nil)]
        ),
        .target(
            name: "AnywhereEngine",
            dependencies: [
                "AnywhereCore",
                .product(name: "AnywhereIP", package: "AnywhereIP"),
                .product(name: "AnywhereQUIC", package: "AnywhereQUIC"),
            ],
            swiftSettings: sharedSettings + [.defaultIsolation(nil)]
        ),
        .target(
            name: "AnywhereData",
            dependencies: [
                "AnywhereCore",
                .product(name: "AnywhereRules", package: "AnywhereRules"),
                .product(name: "YAML", package: "YAML"),
            ],
            resources: [.process("Resources")],
            swiftSettings: sharedSettings + [.defaultIsolation(MainActor.self)]
        ),
    ],
    swiftLanguageModes: [.v6]
)
