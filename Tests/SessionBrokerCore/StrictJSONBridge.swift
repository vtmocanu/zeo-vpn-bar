import Foundation
import StrictJSON

/// The app's strict scanner (duplicate keys refused, depth bounded), behind
/// one call so every broker input goes through it.
enum StrictJSONBridge {
    static let maximumDepth = 4

    static func parse(_ bytes: [UInt8]) throws -> JSONValue {
        try JSONScanner.parse(Data(bytes), maxDepth: maximumDepth)
    }
}
