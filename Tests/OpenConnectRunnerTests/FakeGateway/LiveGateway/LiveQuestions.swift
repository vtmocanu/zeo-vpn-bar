/// One question after the password. Every value is a published dummy.
public struct LiveQuestion: Sendable, Equatable {
    public struct Choice: Sendable, Equatable {
        public let value: String
        public let label: String
    }

    public let message: String
    public let code: String
    /// Shown as a list before the code; empty for a question without one.
    public let choices: [Choice]
    /// The only choice the slot accepts, never the first: so a login that
    /// succeeds shows that the client sent what was chosen.
    public let choice: String?

    /// Not named `answer`, which the client library posts as `password`.
    func form(slot: String) -> String {
        let options = choices.map { "<option value=\"\($0.value)\">\($0.label)</option>" }.joined()
        let list = choices.isEmpty ? "" : "<select name=\"method\" label=\"Method:\">\(options)</select>\n"
        return """
        <?xml version="1.0" encoding="UTF-8"?>
        <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
        <auth id="_challenge"><title>Fixture Gateway \(slot)</title>
        <message>\(message)</message>
        <form method="post" action="/">
        \(list)<input type="password" name="code" label="Fixture code:"/>
        </form></auth></config-auth>
        """
    }

    func accepts(_ reply: LiveLoginExchange.ParsedReply) -> Bool {
        reply.username == nil && reply.password == nil && reply.answer == code && reply.choice == choice
    }
}

/// Two slots for questions that slots A and B do not ask. They run in a role
/// of their own (`--serve-live-questions`), never together with A and B.
extension LiveSlotConfiguration {
    /// Slot C: two questions in a row, with the same field and another code.
    public static let slotC = LiveSlotConfiguration(
        name: "C", port: 18445, username: "fixture-user", password: "fixture-password",
        address: "203.0.113.17", netmask: "255.255.255.240", splitInclude: "203.0.113.16/255.255.255.240",
        serverKeyFile: "slot-c-server.key", caKeyFile: "slot-c-ca.key"
    )

    /// Slot D: one question with a choice list and a code.
    public static let slotD = LiveSlotConfiguration(
        name: "D", port: 18446, username: "fixture-user", password: "fixture-password",
        address: "203.0.113.33", netmask: "255.255.255.240", splitInclude: "203.0.113.32/255.255.255.240",
        serverKeyFile: "slot-d-server.key", caKeyFile: "slot-d-ca.key"
    )

    public static let questionSlots = [slotC, slotD]

    /// What the slot asks after the password, in this order; by name, so a
    /// slot moved to another port asks the same.
    public var questions: [LiveQuestion] {
        switch name {
        case "C":
            [LiveQuestion(message: "Enter the first fixture code.", code: "first-code", choices: [], choice: nil),
             LiveQuestion(message: "Enter the second fixture code.", code: "second-code", choices: [], choice: nil)]
        case "D":
            [LiveQuestion(message: "Choose Fixture message, then enter the fixture code.", code: "fixture-code",
                          choices: [.init(value: "token", label: "Fixture token"), .init(value: "message", label: "Fixture message"),
                                    .init(value: "call", label: "Fixture call")],
                          choice: "message")]
        default: []
        }
    }
}
