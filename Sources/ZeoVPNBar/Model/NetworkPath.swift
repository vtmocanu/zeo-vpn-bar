import Foundation
import Network

/// Whether this Mac has a network connection right now.
protocol NetworkPathSource: Sendable {
    func isUsable() async -> Bool
}

/// For injected graphs, so no test depends on the network of the Mac it runs on.
struct AssumedNetworkPath: NetworkPathSource {
    func isUsable() async -> Bool { true }
}

/// Asks macOS. It sends nothing, and says nothing about a certain gateway.
struct SystemNetworkPath: NetworkPathSource {
    func isUsable() async -> Bool {
        let monitor = NWPathMonitor()
        defer { monitor.cancel() }
        let (answers, continuation) = AsyncStream<Bool>.makeStream()
        monitor.pathUpdateHandler = { continuation.yield($0.status == .satisfied) }
        monitor.start(queue: DispatchQueue(label: "network-path"))
        // The first answer describes the present.
        for await usable in answers { return usable }
        return false
    }
}
