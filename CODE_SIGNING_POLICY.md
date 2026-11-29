# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io),
certificate by [SignPath Foundation](https://signpath.org).

## What is signed

The Windows executable of each [RustyTools release](https://github.com/SnoxV2/RustyTools/releases)
(`rustytools.exe`, in `rustytools-<version>-windows-x86_64.zip`).

It is built from this repository's source code by the
[release workflow](.github/workflows/release.yml) on GitHub-hosted runners,
when a version tag (`v*`) is pushed. SignPath checks that the binary comes
from that automated build before signing it. The macOS binary is not signed.

## Team roles

- Committers and reviewers: [SnoxV2](https://github.com/SnoxV2)
- Approvers: [SnoxV2](https://github.com/SnoxV2)

Every signing request is approved by hand by an approver. All team members
use multi-factor authentication on GitHub and SignPath.

## Privacy policy

This program will not transfer any information to other networked systems
unless specifically requested by the user or the person installing or
operating it.

What RustyTools sends, always on an explicit user action:

- Pings, traceroutes, DNS queries and UDP/TCP packets go only to the targets
  and servers the user enters (or, for the ARP subnet scan, to the addresses
  of the local subnet the user selects).
- MAC vendor lookup in the online mode ("Online (macvendors.com)", chosen by
  the user, local database by default) sends the first three bytes of the
  MAC address (the manufacturer prefix, never the full address) to
  [macvendors.com](https://macvendors.com), whose terms apply to that request.

RustyTools has no telemetry, no update check and no account. Its settings
and logs stay on the computer, in the folders shown on the Settings page.
