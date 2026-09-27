import Foundation

public enum ChallengeResponseError: Error, Equatable, Sendable {
    case duplicateField
    case tooManyAnswers
    case answerTooLong
    case emptyAnswer
    /// A select answer's option index is outside 0...63.
    case invalidSelection
}

/// Holds one text answer so it can live in a dictionary. The secret is wiped
/// by ``SecretBytes`` when the cell is released.
private final class ChallengeAnswerCell {
    let secret: SecretBytes

    init(_ secret: consuming SecretBytes) {
        self.secret = secret
    }
}

/// The user's answers to one ``GatewayAuthForm``, keyed by its prompt. Every
/// text answer, including a password or a one-time code, is secret and move
/// only; dropping the response wipes every answer.
public struct ChallengeResponse: ~Copyable, @unchecked Sendable {
    public static let maximumAnswerBytes = 1_024

    public let promptID: ChallengePromptID
    private var texts: [GatewayAuthFieldName: ChallengeAnswerCell] = [:]
    private var selections: [GatewayAuthFieldName: UInt8] = [:]

    public init(promptID: ChallengePromptID) {
        self.promptID = promptID
    }

    /// Answers a text or password field with 1...1,024 bytes.
    public mutating func setText(_ value: consuming SecretBytes, for field: GatewayAuthFieldName) throws {
        try admit(field)
        guard value.count > 0 else { throw ChallengeResponseError.emptyAnswer }
        guard value.count <= Self.maximumAnswerBytes else { throw ChallengeResponseError.answerTooLong }
        texts[field] = ChallengeAnswerCell(value)
    }

    /// Answers a select field with an option index (0...63).
    public mutating func setSelection(_ index: UInt8, for field: GatewayAuthFieldName) throws {
        try admit(field)
        guard Int(index) < GatewayAuthForm.maximumOptionsPerField else {
            throw ChallengeResponseError.invalidSelection
        }
        selections[field] = index
    }

    /// The answered field names, sorted.
    public var answeredFields: [GatewayAuthFieldName] {
        (Array(texts.keys) + Array(selections.keys)).sorted()
    }

    public borrowing func withText<R>(
        for field: GatewayAuthFieldName,
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) rethrows -> R? {
        guard let cell = texts[field] else { return nil }
        return try cell.secret.withUnsafeBytes(body)
    }

    public borrowing func selection(for field: GatewayAuthFieldName) -> UInt8? {
        selections[field]
    }

    private func admit(_ field: GatewayAuthFieldName) throws {
        guard texts[field] == nil, selections[field] == nil else { throw ChallengeResponseError.duplicateField }
        guard texts.count + selections.count < GatewayAuthForm.maximumFields else {
            throw ChallengeResponseError.tooManyAnswers
        }
    }
}
