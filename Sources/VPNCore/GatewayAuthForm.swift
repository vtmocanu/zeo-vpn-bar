import Foundation

/// The gateway's own form identifier, for display and autofill decisions only:
/// 1...64 bytes of 0x21...0x7E. Responses are keyed by ``ChallengePromptID``.
public struct GatewayFormID: RawRepresentable, Hashable, Sendable {
    public static let maximumBytes = 64

    public let rawValue: String

    public init?(rawValue: String) {
        guard isVisibleASCIIToken(rawValue, maximumBytes: Self.maximumBytes) else { return nil }
        self.rawValue = rawValue
    }
}

/// A form field's name: 1...64 bytes of 0x21...0x7E.
public struct GatewayAuthFieldName: RawRepresentable, Hashable, Comparable, Sendable {
    public static let maximumBytes = 64

    public let rawValue: String

    public init?(rawValue: String) {
        guard isVisibleASCIIToken(rawValue, maximumBytes: Self.maximumBytes) else { return nil }
        self.rawValue = rawValue
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.rawValue.utf8.lexicographicallyPrecedes(rhs.rawValue.utf8)
    }
}

public enum GatewayAuthFormError: Error, Equatable, Sendable {
    case tooManyFields
    case tooManyOptions
    case textTooLong
    case duplicateFieldName
    case invalidOptionIndex
    case emptyForm
}

/// One sign-in form a gateway asked the user to fill in, as the runner sends
/// it: only the fields that need user input. It carries no field value,
/// default or prefill, so no answer ever enters copyable UI state.
///
/// Text members are bounded here but not filtered; the runner redacts them
/// and the UI sanitizes them at display time.
public struct GatewayAuthForm: Equatable, Sendable {
    public static let challengeFormID = "_challenge"
    public static let maximumFields = 16
    public static let maximumOptionsPerField = 64
    public static let maximumOptionsPerForm = 128
    public static let maximumTextBytes = 1_024
    public static let maximumLabelBytes = 256
    public static let maximumOptionLabelBytes = 128

    public let promptID: ChallengePromptID
    public let formID: GatewayFormID
    /// Wire keys `message`, `banner` and `error`; each at most 1,024 UTF-8 bytes.
    public let message: String?
    public let banner: String?
    public let errorText: String?
    /// 1...16 fields with unique names.
    public let fields: [Field]

    public var isSecondFactor: Bool { formID.rawValue == Self.challengeFormID }

    public init(
        promptID: ChallengePromptID,
        formID: GatewayFormID,
        message: String?,
        banner: String?,
        errorText: String?,
        fields: [Field]
    ) throws {
        guard !fields.isEmpty else { throw GatewayAuthFormError.emptyForm }
        guard fields.count <= Self.maximumFields else { throw GatewayAuthFormError.tooManyFields }
        guard [message, banner, errorText].allSatisfy({ ($0?.utf8.count ?? 0) <= Self.maximumTextBytes }) else {
            throw GatewayAuthFormError.textTooLong
        }
        guard Set(fields.map(\.name)).count == fields.count else {
            throw GatewayAuthFormError.duplicateFieldName
        }
        let optionCount = fields.reduce(0) { total, field in
            if case .select(let options) = field.kind { total + options.count } else { total }
        }
        guard optionCount <= Self.maximumOptionsPerForm else { throw GatewayAuthFormError.tooManyOptions }

        self.promptID = promptID
        self.formID = formID
        self.message = message
        self.banner = banner
        self.errorText = errorText
        self.fields = fields
    }

    public struct Field: Equatable, Sendable {
        public let name: GatewayAuthFieldName
        /// At most 256 UTF-8 bytes.
        public let label: String
        public let kind: Kind

        public init(name: GatewayAuthFieldName, label: String, kind: Kind) throws {
            guard label.utf8.count <= GatewayAuthForm.maximumLabelBytes else {
                throw GatewayAuthFormError.textTooLong
            }
            if case .select(let options) = kind {
                guard (1...GatewayAuthForm.maximumOptionsPerField).contains(options.count) else {
                    throw GatewayAuthFormError.tooManyOptions
                }
                guard Set(options.map(\.index)).count == options.count else {
                    throw GatewayAuthFormError.invalidOptionIndex
                }
            }
            self.name = name
            self.label = label
            self.kind = kind
        }
    }

    public enum Kind: Equatable, Sendable {
        case text
        case password
        /// 1...64 options with unique indices in 0...63.
        case select([Option])
    }

    public struct Option: Equatable, Sendable {
        public let index: UInt8
        /// At most 128 UTF-8 bytes.
        public let label: String

        public init(index: UInt8, label: String) throws {
            guard Int(index) < GatewayAuthForm.maximumOptionsPerField else {
                throw GatewayAuthFormError.invalidOptionIndex
            }
            guard label.utf8.count <= GatewayAuthForm.maximumOptionLabelBytes else {
                throw GatewayAuthFormError.textTooLong
            }
            self.index = index
            self.label = label
        }
    }
}

func isVisibleASCIIToken(_ value: String, maximumBytes: Int) -> Bool {
    let bytes = Array(value.utf8)
    return (1...maximumBytes).contains(bytes.count) && bytes.allSatisfy { (0x21...0x7E).contains($0) }
}
