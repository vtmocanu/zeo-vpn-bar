import VPNCore

/// The only gateway-text input accepted by shared renderers. Construction
/// replaces invisible/breaking scalars and applies a finite character cap.
struct GatewayDisplayText: Equatable, Sendable {
    let value: String

    init(_ text: String, maximumCharacters: Int) {
        value = String(DisplayText.sanitize(text).prefix(max(0, maximumCharacters)))
    }
}

struct GatewayChallengeDisplay: Equatable, Sendable {
    struct Option: Equatable, Sendable {
        let index: UInt8
        let displayLabel: GatewayDisplayText
    }

    enum Kind: Equatable, Sendable {
        case text
        case password
        case select([Option])
    }

    struct Field: Equatable, Sendable {
        let name: GatewayAuthFieldName
        let displayLabel: GatewayDisplayText
        let kind: Kind
    }

    let promptID: ChallengePromptID
    let isSecondFactor: Bool
    let message: GatewayDisplayText?
    let banner: GatewayDisplayText?
    let error: GatewayDisplayText?
    let fields: [Field]

    init(_ form: GatewayAuthForm) {
        promptID = form.promptID
        isSecondFactor = form.isSecondFactor
        message = form.message.map { GatewayDisplayText($0, maximumCharacters: GatewayAuthForm.maximumTextBytes) }
        banner = form.banner.map { GatewayDisplayText($0, maximumCharacters: GatewayAuthForm.maximumTextBytes) }
        error = form.errorText.map { GatewayDisplayText($0, maximumCharacters: GatewayAuthForm.maximumTextBytes) }
        fields = form.fields.map { field in
            let kind: Kind
            switch field.kind {
            case .text: kind = .text
            case .password: kind = .password
            case .select(let options):
                kind = .select(options.map {
                    Option(index: $0.index,
                           displayLabel: GatewayDisplayText($0.label, maximumCharacters: GatewayAuthForm.maximumOptionLabelBytes))
                })
            }
            return Field(name: field.name,
                         displayLabel: GatewayDisplayText(field.label, maximumCharacters: GatewayAuthForm.maximumLabelBytes),
                         kind: kind)
        }
    }
}
