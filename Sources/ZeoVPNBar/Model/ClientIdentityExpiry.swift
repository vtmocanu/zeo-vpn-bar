import Foundation
import ProfileStore

/// When a client certificate expires, seen from one moment. Every place that
/// shows it uses this, so they cannot disagree. It warns and never blocks: a
/// wrong clock must not stop a connection that the gateway would accept.
enum ClientIdentityExpiry: Equatable, Sendable {
    static let warningDays = 45
    static let lastNoticeDays = 7

    /// No certificate details, or no expiry date in them.
    case unknown
    case valid(until: Date)
    /// Counted in calendar days, from 1 to ``warningDays``.
    case expires(inDays: Int, on: Date)
    case expiresToday
    /// Decided by the exact time.
    case expired(on: Date)

    init(_ details: ClientIdentityDetails?, now: Date, calendar: Calendar) {
        guard let expires = details?.expires else {
            self = .unknown
            return
        }
        guard now < expires else {
            self = .expired(on: expires)
            return
        }
        let days = calendar.dateComponents(
            [.day], from: calendar.startOfDay(for: now), to: calendar.startOfDay(for: expires)
        ).day ?? 0
        self = switch days {
        case ...0: .expiresToday
        case ...Self.warningDays: .expires(inDays: days, on: expires)
        default: .valid(until: expires)
        }
    }

    var warns: Bool {
        switch self {
        case .unknown, .valid: false
        case .expires, .expiresToday, .expired: true
        }
    }

    /// The notice that fits this moment. Nil when nothing expires soon, and
    /// from the expiry on.
    var notice: CertificateNotice.Stage? {
        switch self {
        case .unknown, .valid, .expired: nil
        case .expires(let days, _): days <= Self.lastNoticeDays ? .withinWeek : .soon
        case .expiresToday: .withinWeek
        }
    }

    /// For the certificate's own card. Nil when the date is unknown.
    func text(in timeZone: TimeZone) -> String? {
        phrase(in: timeZone).map { $0.prefix(1).uppercased() + $0.dropFirst() }
    }

    /// For places that do not otherwise mention the certificate. Nil unless
    /// it is time to warn.
    func warning(in timeZone: TimeZone) -> String? {
        warns ? phrase(in: timeZone).map { "Client certificate " + $0 } : nil
    }

    private func phrase(in timeZone: TimeZone) -> String? {
        func day(_ date: Date) -> String {
            var calendar = Calendar(identifier: .gregorian)
            calendar.timeZone = timeZone
            return date.formatted(Date.FormatStyle(
                date: .long, time: .omitted, locale: Locale(identifier: "en_GB"), calendar: calendar, timeZone: timeZone
            ))
        }
        return switch self {
        case .unknown: nil
        case .valid(let date): "expires on " + day(date)
        case .expires(let days, let date): "expires in \(days) \(days == 1 ? "day" : "days"), on " + day(date)
        case .expiresToday: "expires today"
        case .expired(let date): "expired on " + day(date)
        }
    }
}
