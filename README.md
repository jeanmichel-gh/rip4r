# rip4r

RIP in Ruby (RFC 2453, RIP-2 and RIP-1; RFC 4822, cryptographic
authentication; RFC 2080, RIPng): a library to build, parse and check
RIP messages, valid or not, for routing labs and protocol tests. On it
come the router `rip4rd`, its client `rip4r-cli`, the injector
`rip4r-sim` and `rip4r capture`, which dissects RIP for routescope's
packet pane.

The design is routescope's `docs/design/rip.md`, approved 2026-12-09.
It is built to routescope's `docs/design/protocol-conventions.md`.

RIP is built on the `develop-rip4r` branch, merged into `master` when its
first version is done. `CLAUDE.md`, "Branches", says how.
