import AppControl
import Darwin
import Foundation
import ZeoVPNCLICore

/// The only file in the tool that writes to the standard streams (the
/// repository source scan allowlists exactly this path). Everything written
/// has passed `CLIRender`; the tool never reads or prints a secret.
struct StandardStreams: CLIOutput {
    func out(_ text: String) { FileHandle.standardOutput.write(Data(text.utf8)) }
    func err(_ text: String) { FileHandle.standardError.write(Data(text.utf8)) }
}

let output = StandardStreams()
guard let location = ControlEndpointLocation.standard() else {
    output.err("zeovpn: the per-user directory is unavailable.\n")
    exit(CLIExit.osError.rawValue)
}
let result = CLIRunner.run(
    Array(CommandLine.arguments.dropFirst()),
    transport: ControlSocketClient(location: location),
    output: output
)
exit(result.rawValue)
