import Darwin
import Foundation
import SessionBrokerRuntime

// PRD #20's session broker: the runner's only root entry, started once with
// `sudo` and driven over its standard input and output. The logic lives in
// SessionBrokerRuntime so it is tested without root; this file only sets up
// the process before anything else runs.
BrokerSignals.ignoreTerminal()
Descriptors.closeInherited()
signal(SIGPIPE, SIG_IGN)
umask(0o022)
exit(BrokerEntry.run(arguments: CommandLine.arguments, environment: BrokerEnvironment.reduce()))
