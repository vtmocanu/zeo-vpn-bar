import COpenVPN
import Testing

/// The log record that says which cipher one negotiation agreed on.
@Suite struct RecordTests {
    private static let old = """
    PROTOCOL OPTIONS:
      key-derivation: OpenVPN PRF
      compress: LZO
      data channel: cipher AES-128-CBC, digest SHA1, peer-id 0

    """
    private static let current = """
    PROTOCOL OPTIONS:
      key-derivation: TLS Keying Material Exporter [RFC5705]
      control channel: tls-crypt enabled
      data channel: cipher AES-256-GCM, peer-id 0, aead-epoch

    """

    private func take(_ record: inout copenvpn_record) -> [String]? {
        var taken = copenvpn_record()
        guard copenvpn_record_take(&record, &taken) else { return nil }
        func text<Value>(_ value: Value) -> String {
            withUnsafeBytes(of: value) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        }
        return [text(taken.cipher), text(taken.digest), text(taken.compression)]
    }

    @Test func bothFormsAreRead() {
        var record = copenvpn_record()
        #expect(copenvpn_record_read(&record, Self.old))
        #expect(take(&record) == ["AES-128-CBC", "SHA1", "LZO"])
        #expect(copenvpn_record_read(&record, Self.current))
        #expect(take(&record) == ["AES-256-GCM", "", ""])
    }

    /// The library's line about a route that it could not read.
    @Test func anUnreadRouteIsRead() {
        func read(_ line: String) -> [String]? {
            var route = copenvpn_unread_route()
            guard copenvpn_unread_route_read(&route, line) else { return nil }
            func text<Value>(_ value: Value) -> String {
                withUnsafeBytes(of: value) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            }
            return [route.is_ipv6 ? "6" : "4", route.plain ? "plain" : route.excluded ? "out" : "in", text(route.address), text(route.mask)]
        }
        let four = "exception parsing IPv4 route: ", six = "exception parsing IPv6 route: "
        #expect(read(four + "[route] [a.example.com] [255.255.255.255] [net_gateway] : no") == ["4", "plain", "a.example.com", "255.255.255.255"])
        #expect(read(four + "[route] [a.example.com] [255.255.255.0] [vpn_gateway] : no") == ["4", "in", "a.example.com", "255.255.255.0"])
        #expect(read(four + "[route] [a.example.com] : no") == ["4", "in", "a.example.com", ""])
        #expect(read(four + "[route] [a.example.com] [net_gateway] : no") == ["4", "out", "a.example.com", "net_gateway"])
        #expect(read(four + "[route] [a.example.com] [default] [net_gateway] [bad] : no") == ["4", "plain", "a.example.com", "default"])
        // Brackets inside a word, or more words than the form has.
        for text in ["[route] [a.example.com] [default] [net_gateway] [1] [x] : no", "[route] [a.example.com] [default] [x] [net_gateway] : no",
                     "[route] [a.example.com] [def[ault] [net_gateway] : no", "[route] [a[.example.com] [default] [net_gateway] : no",
                     "[route] [a.example.com] [default] [net_gateway] [b[ad] : no", "[route] [a.example.com] [default] [net_gateway]"] {
            #expect(read(four + text)?[1] == "out", "\(text)")
        }
        #expect(read(six + "[route-ipv6] [a.example.com] [net_gateway] : no") == ["6", "out", "a.example.com", ""])
        #expect(read(four + "[route] : no") == ["4", "in", "", ""] && read(four) == ["4", "in", "", ""] && read(four + "[route] [") == ["4", "in", "", ""])
        #expect(read(four + "[route] [" + String(repeating: "a", count: 400))?[2].count == 279)
        #expect(read("exception parsing DNS settings") == nil && read("") == nil)
    }

    @Test func aRecordIsGoodForOneTunnel() {
        var record = copenvpn_record()
        #expect(take(&record) == nil)
        _ = copenvpn_record_read(&record, Self.current)
        #expect(take(&record) != nil)
        // The second negotiation says nothing readable.
        #expect(!copenvpn_record_read(&record, "Session is ACTIVE"))
        #expect(take(&record) == nil)
    }

    /// The test server is too old to send new settings into a connection, so
    /// only the rule itself is tested here.
    @Test func newSettingsWithoutANegotiationAreNoticed() {
        var record = copenvpn_record()
        #expect(copenvpn_record_begin(&record))
        _ = copenvpn_record_read(&record, Self.current)
        #expect(copenvpn_record_begin(&record))
        #expect(take(&record) != nil)
        #expect(!copenvpn_record_begin(&record))
        copenvpn_record_clear(&record)
        #expect(copenvpn_record_begin(&record))
    }

    @Test(arguments: [
        "PROTOCOL OPTIONS:\n", "PROTOCOL OPTIONS:\n  data channel: cipher , digest SHA1\n",
        "PROTOCOL OPTIONS:\n  data channel: cipher AES-128-CBC, digest \n",
        "PROTOCOL OPTIONS:\n  compress: \n  data channel: cipher AES-256-GCM, peer-id 0\n",
        "PROTOCOL OPTIONS:\n  data channel: cipher \(String(repeating: "A", count: 32)), peer-id 0\n",
    ])
    func anUnreadableRecordReplacesTheEarlierOne(line: String) {
        var record = copenvpn_record()
        _ = copenvpn_record_read(&record, Self.current)
        #expect(copenvpn_record_read(&record, line))
        #expect(take(&record) == nil)
    }
}
