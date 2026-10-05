#if DEBUG
import Darwin
import Foundation
import PrivilegedIPC
import VPNCore
@testable import ZeoVPNHelperCore

enum InterfaceCaseFailure: Error { case noUnit, busyAccepted, disappearedEarly, remained, routeDump, routeChanged, mask }

/// Only rows whose interface column names our own interface are retained.
/// The route destination parser is shared with planted non-host controls.
enum LaneRoutes {
    static func rows(_ dump: String, interface: String) -> Set<String> {
        Set(dump.split(separator: "\n").compactMap { line in
            let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            // netstat may append an expiry column after Netif.
            guard fields.count >= 4, fields[3] == Substring(interface) else { return nil }
            return fields.prefix(4).joined(separator: " ")
        })
    }

    static func hostOnly(_ rows: Set<String>, interface: String) -> Bool {
        guard !rows.isEmpty else { return false }
        return rows.allSatisfy { row in
            let fields = row.split(separator: " ")
            guard fields.count == 4, fields[3] == Substring(interface), fields[2].contains("H") else { return false }
            return ["192.0.2.10", "192.0.2.10/32", "2001:db8::10", "2001:db8::10/128"].contains(String(fields[0]))
        }
    }

    static func capture(interface: String) throws -> Set<String> {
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
        guard process.terminationStatus == 0, let dump = String(data: bytes, encoding: .utf8),
              dump.contains("Destination"), dump.contains("Netif") else { throw InterfaceCaseFailure.routeDump }
        return rows(dump, interface: interface)
    }

    static func selfTest() throws {
        let name = "utun256"
        let hosts = "192.0.2.10 192.0.2.10 UH utun256\n2001:db8::10 link#9 UHL utun256 0"
        let parsed = rows(hosts + "\n192.0.2/24 link#1 U en0", interface: name)
        guard parsed.count == 2, hostOnly(parsed, interface: name),
              !hostOnly([], interface: name),
              !hostOnly(rows("192.0.2/24 link#9 U utun256", interface: name), interface: name),
              !hostOnly(rows("2001:db8::/64 link#9 U utun256", interface: name), interface: name),
              !hostOnly(rows("192.0.2.10 link#9 U utun256", interface: name), interface: name)
        else { throw InterfaceCaseFailure.routeDump }
    }
}

/// Direct production utun/ioctl checks. The runner-held and SIGKILL lifetime
/// checks remain separate; closing our descriptors alone cannot prove them.
func rootInterfaceCases() throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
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
    let installed = try LaneRoutes.capture(interface: name).subtracting(before)
    guard LaneRoutes.hostOnly(installed, interface: name),
          installed.contains(where: { $0.hasPrefix("192.0.2.10 ") || $0.hasPrefix("192.0.2.10/32 ") }),
          installed.contains(where: { $0.hasPrefix("2001:db8::10 ") || $0.hasPrefix("2001:db8::10/128 ") }) else {
        throw InterfaceCaseFailure.routeChanged
    }
    interface.removeHostAddresses()
    guard try LaneRoutes.capture(interface: name) == before else { throw InterfaceCaseFailure.routeChanged }
    report("host-address-routes", "pass", "only-host-routes-added-and-removed")
    interface.close()
    guard if_nametoindex(name) != 0 else { throw InterfaceCaseFailure.disappearedEarly }
    Darwin.close(duplicate)
    ownsDuplicate = false
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while if_nametoindex(name) != 0 && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
    guard if_nametoindex(name) == 0 else { throw InterfaceCaseFailure.remained }
    report("utun-control-descriptors", "pass", "busy-and-final-descriptor-detach")
}
#endif
