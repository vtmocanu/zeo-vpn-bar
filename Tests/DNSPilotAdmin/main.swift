import Darwin
import DNSPilotAdminCore
import Foundation

// The DNS pilot's administrative command. Run through `sudo`; the logic is in
// DNSPilotAdminCore, tested without root.
signal(SIGPIPE, SIG_IGN)
umask(0o077)
setvbuf(stdout, nil, _IONBF, 0)

guard geteuid() == 0, let text = ProcessInfo.processInfo.environment["SUDO_UID"], let uid = UInt32(text), uid != 0 else {
    print("Run this with sudo from your own account.")
    exit(2)
}
let command = PilotCommand(
    rootPath: "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.helper", owner: 0, uid: uid,
    now: { Int64(Date().timeIntervalSince1970) }, interactive: isatty(STDIN_FILENO) == 1 && isatty(STDOUT_FILENO) == 1, print: { print($0) },
    ask: { question in
        print(question, terminator: "")
        return readLine()
    })
exit(command.run(Array(CommandLine.arguments.dropFirst())))
