import VPNCore

/// What one connection attempt ended with.
enum ConnectOutcome: Equatable, Sendable {
    case connected
    /// The other side, or something on the way, refused explicitly.
    case refused
    case failed
    /// The system took no connection attempt, so nothing was sent.
    case notSent
    /// Cancelled before it was decided.
    case interrupted
}

/// What trying one address of a server ended with.
enum AttemptOutcome: Equatable, Sendable {
    /// The address accepted the connection, so no other one is tried.
    case observed(CheckObservation)
    /// The connection was not made.
    case refused
    case failed
    /// Only through a VPN's tunnel: it took no connection, or its period ended.
    case notSent
    /// Cancelled before it was decided.
    case interrupted
}

/// The addresses of a name as they arrive.
struct LookupProgress: Equatable, Sendable {
    enum State: Equatable, Sendable {
        /// Some address family has not reported yet, or more is on its way.
        case open
        /// Both families have reported, with addresses or with none.
        case settled
        /// Some family ended in an error, so addresses may be missing.
        case failed
    }

    var addresses: [IPAddressLiteral] = []
    var state = State.open
    /// The resolver said that the name does not exist.
    var nameNotFound = false
}

/// One running lookup. It goes on listening until it is finished, so an
/// address that arrives while earlier ones are tried is not missed.
protocol HostLookup: Sendable {
    /// Returns once there are more than `count` addresses, once the lookup is
    /// not open any more, or when the task is cancelled.
    func progress(beyond count: Int) async -> LookupProgress
    /// Ends the lookup. What it returns is final: nothing arrives after it.
    func finish() async -> LookupProgress
}

/// What a run does with addresses. Every call returns soon after its task is
/// cancelled, with its sockets closed.
protocol CheckSockets: Sendable {
    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome
    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation
}

/// How a check of this Mac reaches the network. The system lookup and the
/// request for a page are only here, so a VPN's check has no way to use them.
protocol CheckTransport: CheckSockets {
    func ask(for site: WebsiteAddress, at address: IPAddressLiteral) async -> AttemptOutcome
    func lookUp(_ name: String) -> any HostLookup
}
