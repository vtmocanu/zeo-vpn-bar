# Troubleshooting

## The menu bar icon does not appear

Confirm that the executable is still running:

```bash
pgrep -fl ZeoVPNBar
```

Run it from Terminal to see build or launch errors:

```bash
swift run ZeoVPNBar
```

## The package does not build

Confirm the active Swift toolchain:

```bash
swift --version
```

Zeo VPN Bar requires Swift 6 or newer and macOS 14 or newer.

## VPN connections

VPN connection management is not implemented in version 0.0.1. Connection failures cannot yet be diagnosed through the application.
