import Foundation
import PrivilegedIPC
import VPNCore

/// Scalar extraction helpers shared by the payload decoders. Each returns the
/// typed value or `nil`, letting the caller decide whether a `nil` is an
/// `invalidRequest` (wrong JSON type / shape) or an `invalidArgument` (value
/// outside the allowed domain).
enum CodecScalars {
    /// A finite integer token converted to `UInt16`, or `nil` for a non-integer
    /// value or an out-of-range magnitude.
    static func uint16(from value: JSONValue) -> UInt16? {
        guard case .number(let token) = value else { return nil }
        guard let integer = Int(token) else { return nil }
        guard (0...Int(UInt16.max)).contains(integer) else { return nil }
        return UInt16(integer)
    }

    /// The same for `UInt64`, only as ``numberToken(_:)`` writes it.
    static func uint64(from value: JSONValue) -> UInt64? {
        guard case .number(let token) = value, let integer = UInt64(token), String(integer) == token else { return nil }
        return integer
    }

    static func string(from value: JSONValue) -> String? {
        guard case .string(let string) = value else { return nil }
        return string
    }

    static func requestID(from value: JSONValue) -> RequestID? {
        guard let raw = string(from: value) else { return nil }
        return RequestID(rawValue: raw)
    }

    static func profileID(from value: JSONValue) -> ProfileID? {
        guard let raw = string(from: value) else { return nil }
        return ProfileID(rawValue: raw)
    }

    static func operationID(from value: JSONValue) -> OperationID? {
        guard let raw = string(from: value) else { return nil }
        return OperationID(rawValue: raw)
    }

    static func leaseID(from value: JSONValue) -> LeaseID? {
        guard let raw = string(from: value) else { return nil }
        return LeaseID(rawValue: raw)
    }

    static func attemptID(from value: JSONValue) -> AttemptID? {
        guard let raw = string(from: value) else { return nil }
        return AttemptID(rawValue: raw)
    }

    /// The canonical decimal token for an unsigned integer, for emission.
    static func numberToken(_ value: some FixedWidthInteger & UnsignedInteger) -> JSONValue {
        .number(String(value))
    }
}
