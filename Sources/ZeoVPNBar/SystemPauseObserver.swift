import Foundation
import IOKit.pwr_mgt

/// Reports a screen lock and the start of system sleep, so that typed text can
/// be emptied before the screen is left alone.
@MainActor
final class SystemPauseObserver {
    enum Event: Equatable, Sendable {
        case screenLocked
        case sleep
    }

    /// The two messages the system waits on; the C macros for them are not
    /// visible to Swift.
    enum PowerMessage {
        static let canSleep: UInt32 = 0xE000_0270
        static let willSleep: UInt32 = 0xE000_0280
    }

    private let report: @MainActor (Event) -> Void
    private let unlocked: @MainActor () -> Void
    private var lockObservers: [any NSObjectProtocol] = []
    private var port: IONotificationPortRef?
    private var notifier: io_object_t = 0
    private var connection: io_connect_t = 0

    /// `unlocked` hears of an unlocked screen: the Keychain may be open again.
    init(report: @escaping @MainActor (Event) -> Void, unlocked: @escaping @MainActor () -> Void) {
        self.report = report
        self.unlocked = unlocked
    }

    /// Starts listening, for the life of the app: there is no stop, so the
    /// observer must be kept. Returns whether sleep is reported too; a lock is
    /// reported either way. Call it once.
    func start(registerForSleep: (SystemPauseObserver) -> Bool = { $0.registerForSleep() }) -> Bool {
        precondition(lockObservers.isEmpty, "started twice")
        let center = DistributedNotificationCenter.default()
        lockObservers = [
            center.addObserver(forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.report(.screenLocked) }
            },
            center.addObserver(forName: Notification.Name("com.apple.screenIsUnlocked"), object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.unlocked() }
            },
        ]
        return registerForSleep(self)
    }

    private func registerForSleep() -> Bool {
        // The system keeps this pointer, so the observer is never released.
        let context = Unmanaged.passRetained(self).toOpaque()
        connection = IORegisterForSystemPower(context, &port, { context, _, message, argument in
            guard let context else { return }
            let observer = Unmanaged<SystemPauseObserver>.fromOpaque(context).takeUnretainedValue()
            let change = Int(bitPattern: argument)
            // The port delivers on the main queue.
            MainActor.assumeIsolated { observer.receive(message, change: change) }
        }, &notifier)
        guard connection != 0, let port else {
            Unmanaged<SystemPauseObserver>.fromOpaque(context).release()
            return false
        }
        IONotificationPortSetDispatchQueue(port, .main)
        return true
    }

    private func receive(_ message: UInt32, change: Int) {
        let connection = connection
        Self.handle(message, report: report) { IOAllowPowerChange(connection, change) }
    }

    /// Reports sleep before allowing it. Both messages must be answered, or the
    /// Mac waits up to 30 seconds; the app never refuses.
    static func handle(_ message: UInt32, report: @MainActor (Event) -> Void, allow: () -> Void) {
        switch message {
        case PowerMessage.willSleep:
            report(.sleep)
            allow()
        case PowerMessage.canSleep:
            allow()
        default: break
        }
    }
}
