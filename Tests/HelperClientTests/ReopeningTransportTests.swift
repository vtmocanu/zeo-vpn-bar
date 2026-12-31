import Foundation
import Testing
@testable import HelperClient

/// Connections opened by a transport under test. Each answers with its own
/// number until it is invalidated, then fails forever, as a real one does.
private final class Connections: @unchecked Sendable {
    private let lock = NSLock()
    private var reports: [@Sendable () -> Void] = []
    private var dead: Set<Int> = []
    private var sends = 0
    private var channels: [Int32] = []
    private var interruptions: UInt64 = 0
    private var unavailable = false

    var opened: Int { lock.withLock { reports.count } }
    var sent: Int { lock.withLock { sends } }
    /// The descriptors that came with a send.
    var received: [Int32] { lock.withLock { channels } }
    func setUnavailable(_ value: Bool) { lock.withLock { unavailable = value } }

    func open(_ invalidated: @escaping @Sendable () -> Void) -> (any PrivilegedIPCTransport)? {
        lock.withLock {
            guard !unavailable else { return nil }
            reports.append(invalidated)
            return Connection(number: reports.count, owner: self)
        }
    }

    func interrupt() { lock.withLock { interruptions += 1 } }
    fileprivate var interrupted: UInt64 { lock.withLock { interruptions } }
    func kill(_ number: Int) { _ = lock.withLock { dead.insert(number) } }
    func report(_ number: Int) { lock.withLock { reports[number - 1] }() }

    fileprivate func take(_ channel: Int32) { lock.withLock { channels.append(channel) } }
    fileprivate func answer(_ number: Int) throws -> Data {
        try lock.withLock {
            sends += 1
            guard !dead.contains(number) else { throw CocoaError(.xpcConnectionInvalid) }
            return Data([UInt8(number)])
        }
    }

    private struct Connection: PrivilegedIPCTransport {
        let number: Int
        let owner: Connections
        var helperConnection: HelperConnectionNumber { HelperConnectionNumber(interruptions: owner.interrupted) }
        func send(_ request: Data) async throws -> Data { try owner.answer(number) }
        func send(_ request: Data, channel: FileHandle, over connection: HelperConnectionNumber) async throws -> Data {
            guard connection.interruptions == owner.interrupted else { throw CocoaError(.xpcConnectionInterrupted) }
            owner.take(channel.fileDescriptor)
            return try owner.answer(number)
        }
    }
}

@Suite struct ReopeningTransportTests {
    private let connections = Connections()
    private var transport: ReopeningTransport {
        ReopeningTransport { [connections] in connections.open($0) }
    }

    @Test func opensOnceOnTheFirstSend() async throws {
        let transport = transport
        #expect(connections.opened == 0)
        #expect(try await transport.send(Data()) == Data([1]))
        #expect(try await transport.send(Data()) == Data([1]))
        #expect(connections.opened == 1)
    }

    @Test func anInvalidatedConnectionIsReplacedOnTheNextSend() async throws {
        let transport = transport
        _ = try await transport.send(Data())
        connections.kill(1)
        await #expect(throws: CocoaError.self) { try await transport.send(Data()) }
        connections.report(1)
        #expect(try await transport.send(Data()) == Data([2]))
        #expect(connections.opened == 2)
    }

    @Test func aFailedSendIsNotRepeated() async throws {
        let transport = transport
        _ = try await transport.send(Data())
        connections.kill(1)
        await #expect(throws: CocoaError.self) { try await transport.send(Data()) }
        #expect(connections.sent == 2)
        #expect(connections.opened == 1)
    }

    @Test func aLateReportDoesNotDropTheNextConnection() async throws {
        let transport = transport
        _ = try await transport.send(Data())
        connections.report(1)
        _ = try await transport.send(Data())
        connections.report(1)
        #expect(try await transport.send(Data()) == Data([2]))
        #expect(connections.opened == 2)
    }

    @Test func aDescriptorGoesOverTheOpenConnection() async throws {
        let transport = transport
        _ = try await transport.send(Data())
        let channel = FileHandle.nullDevice
        #expect(try await transport.send(Data(), channel: channel, over: HelperConnectionNumber(opened: 1)) == Data([1]))
        #expect(connections.received == [channel.fileDescriptor])
        #expect(connections.opened == 1)
    }

    /// A new connection may be to a helper that does not have the method.
    @Test func aDescriptorOpensNoConnection() async throws {
        let transport = transport
        func sendDescriptor() async {
            await #expect(throws: PrivilegedHelperClientError.helperUnavailableOrUntrusted) {
                try await transport.send(Data(), channel: .nullDevice, over: HelperConnectionNumber(opened: 1))
            }
        }
        #expect(transport.helperConnection == HelperConnectionNumber(opened: 1))
        await sendDescriptor()
        #expect(connections.opened == 0)
        _ = try await transport.send(Data())
        #expect(transport.helperConnection == HelperConnectionNumber(opened: 1))
        connections.report(1)
        #expect(transport.helperConnection == HelperConnectionNumber(opened: 2))
        await sendDescriptor()
        #expect(connections.opened == 1)
        #expect(connections.received.isEmpty)
    }

    /// Another request may have opened a new connection after the version was
    /// agreed.
    @Test func aDescriptorDoesNotGoOverALaterConnection() async throws {
        let transport = transport
        _ = try await transport.send(Data())
        connections.report(1)
        #expect(try await transport.send(Data()) == Data([2]))
        await #expect(throws: PrivilegedHelperClientError.helperUnavailableOrUntrusted) {
            try await transport.send(Data(), channel: .nullDevice, over: HelperConnectionNumber(opened: 1))
        }
        #expect(connections.received.isEmpty)
        #expect(try await transport.send(Data(), channel: .nullDevice, over: HelperConnectionNumber(opened: 2)) == Data([2]))
        #expect(connections.received.count == 1)
    }

    /// The system starts the helper again on the same connection, and it may be
    /// another one by then.
    @Test func aDescriptorDoesNotGoToALaterRunOfTheHelper() async throws {
        let transport = transport
        _ = try await transport.send(Data())
        let agreed = transport.helperConnection
        connections.interrupt()
        #expect(try await transport.send(Data()) == Data([1]))
        #expect(transport.helperConnection != agreed)
        await #expect(throws: CocoaError.self) { try await transport.send(Data(), channel: .nullDevice, over: agreed) }
        #expect(connections.received.isEmpty)
        #expect(try await transport.send(Data(), channel: .nullDevice, over: transport.helperConnection) == Data([1]))
        #expect(connections.opened == 1)
    }

    @Test func aConnectionThatCannotOpenIsTriedAgain() async throws {
        let transport = transport
        connections.setUnavailable(true)
        await #expect(throws: PrivilegedHelperClientError.helperUnavailableOrUntrusted) {
            try await transport.send(Data())
        }
        connections.setUnavailable(false)
        #expect(try await transport.send(Data()) == Data([1]))
    }
}
