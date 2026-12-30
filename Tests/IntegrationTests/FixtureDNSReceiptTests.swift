import Foundation
import PrivilegedLaneProtocol
import Testing

struct FixtureDNSReceiptTests {
    @Test("receipts round-trip; anything else on the fixture channel is refused")
    func strict() {
        for receipt in [FixtureDNSReceipt.answered(nonce: "n0123456789abcdef"), .exhausted] {
            #expect(FixtureDNSReceipt.decode(receipt.body) == receipt)
        }
        for refused in ["dns-query:n0123456789ABCDEF", "dns-query:n0123456789abcde", "dns-query:n0123456789abcdef0",
                        "dns-query:x0123456789abcdef", "dns-query:", "dns-query:n0123456789abcdef\n", "dns-answers-exhausted ",
                        "tunnel-established", ""] {
            #expect(FixtureDNSReceipt.decode(Data(refused.utf8)) == nil, "\(refused)")
        }
        #expect(FixtureDNSReceipt.decode(Data([0xff, 0xfe])) == nil)
    }
}
