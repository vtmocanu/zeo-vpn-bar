#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedIPC
import VPNCore
@testable import ZeoVPNHelperCore

enum InterfaceCaseFailure: Error { case noUnit, busyAccepted, disappearedEarly, remained, routeDump, routeChanged, mask }

/// Whole-table snapshots preserve destination, gateway and interface changes.
/// Only flags/expiry of other host-cache entries are normalized. Additions,
/// removals and protected routes are never hidden.
enum LaneRoutes {
    private static let fixtureDestinations: Set<String> = ["192.0.2.10", "192.0.2.10/32", "2001:db8::10", "2001:db8::10/128"]
    private static let protectedDestinations = fixtureDestinations.union([
        "198.51.100.77", "198.51.100.77/32", "default", "0.0.0.0", "0.0.0.0/0", "::", "::/0",
    ])

    static func rows(_ dump: String, interface: String?) -> Set<String> {
        Set(dump.split(separator: "\n").compactMap { line in
            let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard fields.count >= 4, fields[0] != "Destination" else { return nil }
            let destination = String(fields[0])
            let flags = fields[2]
            let gatewayParts = fields[1].split(separator: ":", omittingEmptySubsequences: false)
            let macGateway = gatewayParts.count == 6 && gatewayParts.allSatisfy { part in
                (1...2).contains(part.count) && part.utf8.allSatisfy {
                    (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
                }
            }
            let expiringNeighbour = fields.count == 5,
                otherInterface = String(fields[3]) != interface && (fields[3] != "lo0" || macGateway),
                neighbourFlags = flags.contains("H") && (flags.contains("W") || flags.contains("L")),
                literal = IPAddressLiteral(rawValue: destination.components(separatedBy: "%")[0]) != nil
            let unscoped = destination.components(separatedBy: "%")[0]
            let protected = protectedDestinations.contains(destination) || protectedDestinations.contains(unscoped)
            if otherInterface && neighbourFlags && literal && !protected {
                if fields.count == 4 || expiringNeighbour {
                    let semantic = String(flags.filter { "RBS".contains($0) }.sorted())
                    return [destination, String(fields[1]), "HOST-CACHE" + semantic, String(fields[3])].joined(separator: " ")
                }
            }
            return fields.joined(separator: " ")
        })
    }

    static func hostOnly(_ rows: Set<String>) -> Bool {
        guard !rows.isEmpty else { return false }
        return rows.allSatisfy { row in
            let fields = row.split(separator: " ")
            guard fields.count >= 4, fields[2].contains("H") else { return false }
            return fixtureDestinations.contains(String(fields[0]))
        }
    }

    static func validAddressDelta(before: Set<String>, after: Set<String>) -> Bool {
        before.isSubset(of: after) && hostOnly(after.subtracting(before))
    }

    static func capture(interface: String?) throws -> Set<String> {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/netstat")
        process.arguments = ["-rn"]
        process.environment = [:]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        defer {
            if process.isRunning {
                process.terminate()
                process.waitUntilExit()
            }
        }
        var bytes = Data()
        while true {
            let chunk = try output.fileHandleForReading.read(upToCount: 65_536) ?? Data()
            if chunk.isEmpty { break }
            guard bytes.count + chunk.count <= 4 * 1_024 * 1_024 else {
                process.terminate()
                process.waitUntilExit()
                throw InterfaceCaseFailure.routeDump
            }
            bytes.append(chunk)
        }
        process.waitUntilExit()
        guard process.terminationStatus == 0, let dump = String(data: bytes, encoding: .utf8) else { throw InterfaceCaseFailure.routeDump }
        let headers = dump.split(separator: "\n").map { $0.split(whereSeparator: { $0 == " " || $0 == "\t" }) }
            .filter { $0.first == "Destination" }
        guard !headers.isEmpty, headers.allSatisfy({ Array($0.prefix(4)) == ["Destination", "Gateway", "Flags", "Netif"] }) else {
            throw InterfaceCaseFailure.routeDump
        }
        return rows(dump, interface: interface)
    }

    static func selfTest() throws {
        let name = "utun256"
        let hosts = "192.0.2.10 192.0.2.10 UH utun256\n2001:db8::10 link#9 UHL lo0 0"
        let parsed = rows(hosts, interface: name)
        let baseline = rows("default 192.0.2.1 UG en0", interface: name)
        guard parsed.count == 2, hostOnly(parsed), !hostOnly([]),
              !hostOnly(rows("192.0.2/24 link#9 U utun256", interface: name)),
              !hostOnly(rows("2001:db8::/64 link#9 U en0", interface: name)),
              !hostOnly(rows("192.0.2.10 link#9 U utun256", interface: name)),
              !hostOnly(rows(hosts + "\ndefault 192.0.2.1 UG en0", interface: name)),
              !hostOnly(rows(hosts + "\n198.51.100.7 link#1 UH lo0", interface: name)),
              rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLW en0 20", interface: name)
                == rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWi en0", interface: name),
              !rows("198.51.100/24 aa:bb:cc:dd:ee:ff UHLW en0 20", interface: name).isEmpty,
              !rows("192.0.2.10 aa:bb:cc:dd:ee:ff UHLW en0 20", interface: name).isEmpty,
              !rows("198.51.100.77 aa:bb:cc:dd:ee:ff UHLW en0 20", interface: name).isEmpty,
              !rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLW utun256 20", interface: name).isEmpty
              && validAddressDelta(before: baseline, after: baseline.union(parsed))
              && !validAddressDelta(before: baseline, after: parsed)
              && !validAddressDelta(before: baseline, after: parsed.union(rows("default 198.51.100.1 UG en0", interface: name)))
        else { throw InterfaceCaseFailure.routeDump }
        for (before, after) in [
            ("2001:db8::7%en0 aa:bb:cc:dd:ee:ff UHLWI en0", "2001:db8::7%en0 aa:bb:cc:dd:ee:ff UHLWIi en0"),
            ("198.51.100.7 192.0.2.1 UHWI utun12", "198.51.100.7 192.0.2.1 UHWIi utun12 30"),
            ("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWI lo0", "198.51.100.7 aa:bb:cc:dd:ee:ff UHLWIi lo0 30"),
        ] {
            guard rows(before, interface: name) == rows(after, interface: name),
                  rows(before, interface: name) != rows(after.replacingOccurrences(of: "198.51.100.7", with: "198.51.100.8").replacingOccurrences(of: "2001:db8::7", with: "2001:db8::8"), interface: name),
                  !validAddressDelta(before: baseline, after: baseline.union(rows(after, interface: name))) else { throw InterfaceCaseFailure.routeDump }
        }
        for row in ["default 192.0.2.1 UHLWI en0", "192.0.2.10 192.0.2.1 UHLWI en0",
                    "198.51.100.77 192.0.2.1 UHLWI en0", "198.51.100.7 192.0.2.1 UHLWI utun256"] {
            guard rows(row, interface: name) != rows(row + "i", interface: name),
                  rows(row, interface: name) != rows(row.replacingOccurrences(of: "UHLWI", with: "UHLWIi"), interface: name) else { throw InterfaceCaseFailure.routeDump }
        }
        for flag in ["R", "B", "S"] {
            for row in ["198.51.100.7 192.0.2.1 UHWI utun12", "198.51.100.7 aa:bb:cc:dd:ee:ff UHWI lo0"] {
                guard rows(row, interface: name) != rows(row.replacingOccurrences(of: "UHWI", with: "UHWI" + flag), interface: name) else {
                    throw InterfaceCaseFailure.routeDump
                }
            }
        }
        let loopback = "198.51.100.7 aa:bb:cc:dd:ee:ff UHLWI lo0"
        guard rows(loopback, interface: name) != rows(loopback.replacingOccurrences(of: "aa:bb:cc:dd:ee:ff", with: "aa:bb:cc:dd:ee:01"), interface: name),
              rows("192.0.2.10 aa:bb:cc:dd:ee:ff UHLWI lo0", interface: name)
                != rows("192.0.2.10 aa:bb:cc:dd:ee:ff UHLWIi lo0", interface: name) else { throw InterfaceCaseFailure.routeDump }
        guard rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWI en0 !", interface: name)
                == rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWI en0 20", interface: name),
              rows("198.51.100.7 link#1 UHLWI lo0", interface: name)
                != rows("198.51.100.7 link#1 UHLWIi lo0 30", interface: name) else { throw InterfaceCaseFailure.routeDump }
    }
}

/// Direct production utun/ioctl checks. The runner-held and SIGKILL lifetime
/// checks remain separate; closing our descriptors alone cannot prove them.
func rootInterfaceCases() throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    let beforeCreation = try LaneRoutes.capture(interface: nil)
    let provider = POSIXTunnelInterfaces()
    var selected: (Int, any TunnelInterface)?
    for unit in 256...383 {
        do { selected = (unit, try provider.openInterface(unit: unit)); break }
        catch TunnelInterfaceError.unitBusy { continue }
    }
    guard let (unit, interface) = selected else { throw InterfaceCaseFailure.noUnit }
    defer { interface.removeHostAddresses(); interface.close() }
    let name = interface.name.rawValue
    guard if_nametoindex(name) != 0 else { throw InterfaceCaseFailure.disappearedEarly }
    do {
        let unexpected = try provider.openInterface(unit: unit)
        unexpected.close()
        throw InterfaceCaseFailure.busyAccepted
    } catch TunnelInterfaceError.unitBusy {}
    let duplicate = try interface.duplicateDescriptor()
    var ownsDuplicate = true
    defer { if ownsDuplicate { Darwin.close(duplicate) } }
    let before = try LaneRoutes.capture(interface: name)
    try interface.applyHostAddresses(ipv4: IPAddressLiteral(rawValue: "192.0.2.10"),
        ipv6: IPAddressLiteral(rawValue: "2001:db8::10"), mtu: 1400)
    let afterInstallation = try LaneRoutes.capture(interface: name)
    let installed = afterInstallation.subtracting(before)
    guard LaneRoutes.validAddressDelta(before: before, after: afterInstallation),
          installed.contains(where: { $0.hasPrefix("192.0.2.10 ") || $0.hasPrefix("192.0.2.10/32 ") }),
          installed.contains(where: { $0.hasPrefix("2001:db8::10 ") || $0.hasPrefix("2001:db8::10/128 ") }) else {
        throw InterfaceCaseFailure.routeChanged
    }
    interface.removeHostAddresses()
    guard try LaneRoutes.capture(interface: name) == before else { throw InterfaceCaseFailure.routeChanged }
    let routeRecord = try hostRouteRecord(installed, testInterface: name)
    interface.close()
    guard if_nametoindex(name) != 0 else { throw InterfaceCaseFailure.disappearedEarly }
    Darwin.close(duplicate)
    ownsDuplicate = false
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while if_nametoindex(name) != 0 && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
    guard if_nametoindex(name) == 0 else { throw InterfaceCaseFailure.remained }
    guard try LaneRoutes.capture(interface: nil) == beforeCreation else { throw InterfaceCaseFailure.routeChanged }
    _ = try reportHostRoutes(routeRecord)
    report("utun-control-descriptors", "pass", "busy-and-final-descriptor-detach")
}

private struct HostRouteObservation: Encodable {
    let family: String
    let interfaceKind: String
    let interfaceIndex: UInt32
}

private struct HostRouteRecord: Encodable {
    let caseID = "host-address-routes"
    let status = "pass"
    let reason = "only-host-routes-added-and-removed"
    let observations: [HostRouteObservation]
}

private func hostRouteRecord(_ rows: Set<String>, testInterface: String) throws -> HostRouteRecord {
    let observations = try rows.map { row in
        let fields = row.split(separator: " ")
        guard fields.count >= 4 else { throw InterfaceCaseFailure.routeDump }
        let interface = String(fields[3])
        let index = if_nametoindex(interface)
        guard index != 0 else { throw InterfaceCaseFailure.routeChanged }
        return HostRouteObservation(family: fields[0].hasPrefix("192.0.2.10") ? "ipv4" : "ipv6",
            interfaceKind: interface == testInterface ? "test-interface" : interface == "lo0" ? "loopback" : "other-interface",
            interfaceIndex: index)
    }.sorted { ($0.family, $0.interfaceIndex) < ($1.family, $1.interfaceIndex) }
    return HostRouteRecord(observations: observations)
}

private func reportHostRoutes(_ record: HostRouteRecord, to descriptor: Int32 = STDOUT_FILENO) throws -> LaneReportWriteResult {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    return writeLaneReport(try encoder.encode(record) + Data([10]), to: descriptor)
}

func hostRouteReportControls() throws {
    var pair: [Int32] = [-1, -1]
    guard pipe(&pair) == 0 else { throw LaneMessageError.ioFailure }
    defer { pair.forEach { if $0 >= 0 { Darwin.close($0) } } }
    let record = HostRouteRecord(observations: [])
    guard try reportHostRoutes(record, to: pair[1]) == .written else { throw LaneMessageError.ioFailure }
    var bytes = [UInt8](repeating: 0, count: 4096)
    let count = Darwin.read(pair[0], &bytes, bytes.count)
    guard count > 0, (try JSONSerialization.jsonObject(with: Data(bytes.prefix(count)))) is [String: Any] else { throw LaneMessageError.ioFailure }
    Darwin.close(pair[0]); pair[0] = -1
    guard try reportHostRoutes(record, to: pair[1]) == .closed else { throw LaneMessageError.ioFailure }
}
#endif
