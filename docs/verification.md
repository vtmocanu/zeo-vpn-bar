# OpenConnect verification

## Unprivileged checks, 2026-10-05

The first integration journey runs the real runtime, OpenConnect adapter,
verified auth child, client, wire codec, helper router, lease coordinator,
supervisor, and real tunnel child against a local TLS fixture. It verifies
password authentication, tunnel metadata, the recorded host-address/MTU
application request, disconnect, child reaping, and descriptor closure.

The test injects interface creation/address ioctls, the assigned-address
table, account lookup, and desktop-user process launch/enumeration. Reserved
UIDs are virtual in this test. Runner staging uses the real stager and
verifier with a test-directory anchor. The tunnel uses a datagram socket
pair. This does not prove root privilege drops or real interface creation.

Both lane executable targets build in debug. The root executable's self-test
checks role, invoking-identity, and executable ownership rules. A symbol scan
requires no OpenConnect or crypto-stack symbols in that executable, with the
real runner as a positive control. Both Release entry points refuse lane
execution. The accessibility executable is separate and refuses root.

## Pending local lanes

The root and accessibility executables currently provide guard and linkage
controls; their case implementations are pending. The printed sudo command
does not execute sudo. Do not treat a build or a self-test as a root-case pass.

- macOS 14: blocked, no host.
- Current macOS root cases: pending implementation and a user session.
- Concurrent real gateways and real certificate import: pending a user session.
- Hosted accessibility and combining-mark overdraw: pending implementation and
  a user Accessibility grant.
- Signed helper and live daemon: blocked by the signed-lane prerequisites.

Only sanitized named-case results belong here. Do not record real endpoints,
profile names, usernames, pins, secrets, or private screenshots.
