# CLAUDE.md

A guide for AI agents working on rip4r. Read it before changing
anything.

## What this is

rip4r is a pure Ruby library to build, parse and check RIP: RIP-1 and
RIP-2 (RFC 2453), their cryptographic authentication (RFC 4822) and
RIPng (RFC 2080). It is for routing labs and protocol tests, as bgp4r
scripts BGP peers and bfd4r BFD. Its runtime needs only Ruby and its
default gems.

Programs will be built on the library:

| Program | What it is |
| --- | --- |
| `rip4rd` | a RIP router: learns routes, sends updates, times routes out, puts them in the kernel |
| `rip4r-cli` | `rip4rd`'s client, over its socket |
| `rip4r-sim` | an injector and fault source, over HTTP: crafted messages and misbehaving neighbors |
| `rip4r capture` | RIP dissected for routescope's packet pane, one frame at a time |

It is one of the owner's routing repositories, with bgp4r, ospfv2, isis,
bfd4r, vtep4r, ldp4r and datalink-socket. routescope, the web console
for their labs, will read `rip4rd`. Neither program knows routescope
exists.

The design is routescope's `docs/design/rip.md`, approved 2026-12-09.
It is built to routescope's `docs/design/protocol-conventions.md`, the
one way to build a protocol across the repositories, with its
amendments 1 and 2. When this file does not say, do what those say,
then what bfd4r and ldp4r do, then bgp4r and vtep4r.

## Branches

rip4r is the first repository built on a long-lived `develop-rip4r` branch,
an experiment (routescope `docs/design/develop-branch.md`, approved
2026-12-14). The owner judges it after RIP's first version, before
EIGRP and PIM-SM start.

- `master` holds what the other repositories may use: routescope's
  pins, vm-update, `:latest` images. `develop-rip4r` holds RIP while it is
  built. `develop-rip4r` was cut from `master`'s first commit.
- **The long branch has a name of its own**, `develop-rip4r`, so it is
  never taken for another protocol's; eigrp4r's is `develop-eigrp` (the
  owner, 2026-12-14).
- **A topic is a `claude/<topic>` branch, and its pull request's base
  is `develop-rip4r`**, never `master`. `gh pr create --base develop-rip4r`.
- **A topic meets every rule a topic on `master` would** (the owner,
  2026-12-14: "same testing and commit requirements as all the other
  protocols, the only difference is that we commit / merge into a
  development branch"): one commit per topic with its tests and
  documents, the full suite and CI green before it merges, a fix with
  a test that failed before it, `protocol-conventions.md` and its
  interop stages. Only the merge target differs.
- Update a topic branch by rebasing on `origin/develop-rip4r` and pushing
  with `--force-with-lease`. Never merge `develop-rip4r` into it.
- Every merge is a merge commit. The repository allows nothing else.
- CI runs on pull requests into either branch, and on pushes to both.
  Both branches require its checks, refuse a force push and cannot be
  deleted. No review is required.
- **`develop-rip4r` merges into `master`** after `rip.md`'s step 6, by one
  pull request with a merge commit, listing the topics it carries.
  `develop-rip4r` stays for RIPng (step 9) and FRR's behaviour (step 10), and
  merges again after them.
- A fix needed on `master` before then goes back to `develop-rip4r` by a pull
  request from `master` into `develop-rip4r`, with a merge commit. None is
  expected.
- routescope's integration (step 7) builds from `master`: a routescope
  pin must be reachable from upstream `master`, and vm-update builds
  `:latest` from `~/rip4r` on `master`. An image
  of `develop-rip4r` on ospflab is a branch image, `rip4r:SHORTSHA`, from
  `~/routescope/tools/vm-build rip4r develop-rip4r --for PURPOSE`.

### What to record, to judge the model

Kept in "Where the work is going", below, as the work goes:

- each merge into `develop-rip4r`, its date and pull request;
- any time `develop-rip4r` went red after a topic merged green;
- any merge from `master` into `develop-rip4r`, and its conflicts;
- any pull request opened against `master` by mistake;
- at the merge into `master`: the days since the cut, its commits and
  lines, and whether its review found anything the topics' reviews
  had not.

## Layout

What is built so far is marked in "Where the work is going". The
layout as the design has it:

```
rip4r.rb            the entry point: requires the whole library
rip/version.rb      RIP::VERSION
rip/codec.rb        RIP::Codec: the field helpers the codec classes share
rip/message.rb      RIP::Message, RIP-1 and RIP-2 (RFC 2453 3.6, 4), and
                    RIP::Message::Ng, RIPng (RFC 2080 2.1)
rip/entry.rb        RIP::Entry: V1, V2, Ng and NgNextHop
rip/auth.rb         RIP::Auth: Password (type 2), Crypto (type 3) with its
                    trailer, Unknown
rip/validation.rb   RIP::Validation: the receive rules, by finding
rip/security_association.rb
                    RIP::SecurityAssociation (RFC 4822 2.2): keyed MD5
                    and HMAC-SHA, sign and verify; RIP::KeyChain, an
                    interface's associations and their lifetimes
rip/classful.rb     RIP::Classful: RIP-1's view of an address (3.7, 4.3)
rip/router.rb       RIP::Router: the table, input and output, timers
rip/fault.rb        RIP::Fault: the catalog of crafted messages
rip/behaviour.rb    RIP::Behaviour: neighbors that misbehave over time
rip/runtime/        the clock and the scheduler, as bfd4r's
rip/logging.rb      RIP::Logging: a logger is a callable, as bfd4r's
rip/daemon/         rip4rd and rip4r-cli, split as bfd4r's daemon:
                    config.rb (the file), core.rb (the Router in octets,
                    neighbors, show methods; no sockets or threads),
                    events.rb, runner.rb (the one thread), api.rb (JSON
                    lines on a Unix socket), client.rb, cli.rb,
                    loopback.rb (an in-memory network for tests),
                    udp.rb (a socket per interface, port 520, and
                    its link's state), link_watch.rb (netlink's link
                    events), candidate.rb (config.*: the candidate,
                    commit and rollback), set_lines.rb (the file as set
                    lines), server.rb (the rip4rd program)
rip/kernel/         rip4rd's routes in the kernel: netlink.rb (rtnetlink
                    in Ruby, ospfv2's), writer.rb (only our own routes,
                    as ospfd's Fib::Manager), memory.rb (a kernel for
                    tests)
rip/capture.rb      rip4r capture: tcpdump's pcap as JSON lines, for
                    routescope's packet pane; rip/capture/ holds the
                    field helper, the pcap reader and the frame layers
                    (the codec's to_capture is in its own files)
rip/sim/            rip4r-sim, split as bfd4r-sim: config.rb (the file),
                    wire.rb (the neighbor's socket, crafted sends and a
                    raw socket for a forged source), injector.rb (send,
                    faults, the neighbor and its scripts), http.rb,
                    server.rb (the program); its thread is
                    rip/runtime/loop.rb
exe/                the programs
Dockerfile          the images routescope builds: rip4r (rip4rd,
                    rip4r-cli, rip4r-sim), rip4r-capture, and a test
                    stage that runs the unit tier
test/unit/          the unit tier: one test file per source file
                    test/run_unit.rb runs them in one Ruby,
                    test/run_alone.rb each in its own
test/unit/docs/     tests that hold docs/ to the code
test/functional/    the functional tier: Routers, faults and behaviours,
                    daemons' Cores over Loopback, the API on a socket,
                    in one process; test/run_functional.rb runs it
test/interop/       the root tier: against FRR's ripd and ripngd, and
                    rip4rd in namespaces on port 520, in the kernel,
                    with links that fail, with commits, captured, and
                    against rip4r-sim; test/support/rip4rd_lab.rb
                    makes the namespaces;
                    test/run_interop.rb runs it
test/support/       helpers for the tests
test/fixtures/      captures of FRR's ripd and ripngd
docs/               building-objects.md, then daemon.md, sim.md,
                    capture.md, fault-matrix.md
```

## Conventions

- **Every codec follows bgp4r's and ospfv2's practices, in code and in
  tests** (the owner, 2026-12-14: "all parsing encoding (aka codec)
  needs to follow bgp4r ospf4r etc ... practices for code, tests ( unit,
  fonctional, interop ... )"). That is routescope's
  `docs/design/protocol-conventions.md`: the codec built four ways,
  each class with public `encode`, `parse`, `to_hash`, `to_s` and
  `to_shex`, types through a registry with `Unknown` kept, the
  `to_hash` catalog, the guide held by a test; `validation.rb` with
  receive policies; the four test tiers, with the wire check against
  FRR in `test/interop` while a feature is built; the file layout and
  test style of bgp4r (`Name_Test < Test::Unit::TestCase`, one test
  file per source file). The shared sections of this file, "Interop
  in stages", "Rules for agents" and "Sharing ospflab", are the other
  repositories' text, word for word, with RIP's own after it. Checked
  against step 1 and the other repositories on 2026-12-14, all fixed in
  #4: `parse` was private; `RIP::Auth` picked its class with a `case`;
  there was no interop tier; an entry read alone refused octets past
  its 20; type 3's worked out lengths wrapped where they should raise;
  the interop section was rewritten rather than shared. The functional
  tier came with step 3: our Router against each fault and behaviour.

- **Building and encoding are never validated, and that is a feature.**
  This library is for negative testing. It must put on the wire any
  command, version, AFI, metric, mask or authentication, so a real RIP
  can be watched handling them. Never add a check to a constructor, to
  `encode` or to `to_hash` that refuses something merely invalid.
  - Validation lives in one place, `rip/validation.rb`, and runs only
    on what was received. Each finding has its name, its section and
    the action the RFC asks for.
  - A constructor may refuse only what it cannot represent at all, such
    as a metric above 2^32 - 1 or a password over 16 octets, since the
    alternative is silently sending another value.
- **Keep what you cannot read, and write it back.** An unknown command,
  AFI or authentication type is kept with its octets. A length that
  lies is kept as it came. `encode` gives back what arrived, byte for
  byte.
  - An object read alone, or copied, keeps every octet it is given,
    past its own length too, as `extra`. A container hands each part
    only the octets its length gives it: a message hands each entry
    its 20.
  - A length the codec works out must fit its field, or it raises.
    An explicit length is sent as given. The catalog test compares
    octets every way in.
- **Every class is built four ways:** from field values, a hash, its
  wire bytes or another instance. `encode` returns wire bytes,
  `to_hash` a hash that round trips through `new`, `to_s` tcpdump's
  form where it has one. `docs/building-objects.md` is the guide, and
  a test runs it.
  - **A String is always wire bytes.** A field that is a String goes in
    a hash.
  - **A constructor does not consume its String.** It reads with
    `byteslice`, never `slice!`.
- **Every codec class has an entry in `test/unit/to_hash_catalog.rb`.**
  A test finds the classes in the code and fails on one without.
- **Tests check round trips** against real captures where there is one.
  One test file per source file, with the same name and `_test.rb`.
- **Every Validation rule has a test named for it.** A test fails on a
  rule without one.
- **The rules are `rip.md`'s table, checked against the RFCs in step 1.**
  Three were added then: `unknown_afi` (RFC 2453 3.6 and 5.2: an entry
  of another family is not IP's), `bad_prefix_length` (RFC 2080 2.4.2)
  and `next_hop_not_link_local` (RFC 2080 2.1.1).
- **Runtime gems: none.** `json`, `socket`, `openssl` and `yaml` ship
  with Ruby. A gem needs a reason in the pull request.
- **One thread owns the protocol state.** Socket readers and the API
  only hand work to it.
- Do not redefine methods of standard library classes.
- Do not mutate string literals. CI runs with
  `--enable-frozen-string-literal`. An octet buffer is `String.new`,
  which is binary, never `+''`.
- Two space indent.
- A new Ruby file starts with the GPL header of `rip/message.rb`, with
  "This file is part of RIP4R". The license for now is GPL 3 or later,
  until the owner reviews the licenses of all the repositories
  together.

## Time and execution

As isis and bfd4r (routescope `docs/design/protocol-conventions.md`,
part 8):

- **Protocol code never reads the system clock and never sleeps.**
  `RIP::Router` is given a `RIP::Runtime::Scheduler` on a clock; its
  timers are the scheduler's. It is told what arrives, and answers with
  what to send (`on_send`) and the route changes (`on_event`); it keeps
  no thread or socket. Tests run it on a `ManualClock`.
- Time is seconds as a Float, on a monotonic clock. The clock's
  `wall`, a Time, is for log lines and for one decision: the lifetimes
  of security associations, which RFC 4822 2.2 gives as a day and time.
  The Router reads it from its scheduler's clock.
- Randomness is injected, so a test with a seed runs the same every
  time. RIP needs it: the update timer's offset and the triggered
  update's wait (RFC 2453 3.8, 3.10.1).
- A time guard test scans `rip/` for `Time.now`,
  `Process.clock_gettime` and `sleep`. Only `rip/runtime/clock.rb` may
  read the system clock.

## The kernel

From the design (`rip.md`, "The daemon"):

- rip4rd installs its routes with protocol 189 (`rip`), 190 for RIPng,
  the numbers FRR names in `/etc/iproute2/rt_protos.d/frr.conf`.
- It replaces or deletes a route only if the route carries its own
  protocol number, refuses a protocol number another daemon uses, and
  never overwrites another protocol's route to the same prefix, as
  ospfd's `fib/manager.rb` does.
- A route's metric in the kernel is 120, FRR's RIP distance.

Measured on Linux 7.0 with `ip route` (2026-12-14), which is why the
writer does what it does (`rip/kernel/netlink.rb`):

| Request | The kernel |
| --- | --- |
| An exclusive add where another protocol has the prefix at our metric | refuses it: `File exists` |
| A replace there | overwrites the other protocol's route: so only a route we put there is replaced |
| A delete naming protocol 189, where the route is another's | refuses it: `No such process` |
| A delete naming no protocol | deletes another's route: so every delete names 189 |
| Two routes to a prefix at different metrics | keeps both, and uses the lower |

The file's `kernel` block (`install`, `metric`, `protocol`, `table`) is
ospfd's; a protocol number iproute2, FRR or one of our daemons names is
refused by name.

## Other daemons are for interop

FRR's `ripd` and `ripngd` are what rip4r is tested against, in the wire
tests, the mixed-vendor test and routescope's labs. They do not replace
it. Released FRR only, never FRR built from master: the runner's Ubuntu
package in CI, and `quay.io/frrouting/frr:10.7.1` on ospflab.

Measured from FRR 10.7.1's `ripd` and `ripngd`, two routers on one
Docker network on ospflab, 2026-12-14 (`test/fixtures/frr-*.pcap`,
held by `test/unit/frr_fixtures_test.rb`):

- Each starts with a whole table request, then answers the other's
  request by unicast to port 520 (521), then multicasts updates.
- Its requests carry no authentication entry, even with a password or
  MD5 configured. A receiver that discards unauthenticated messages
  (RFC 2453 5.2) leaves FRR's requests unanswered; FRR then learns from
  the periodic updates.
- Keyed MD5: the Authentication Data Length is 20 by default, the
  digest's 16 plus the trailer's four octets, and 16 with
  `ip rip authentication mode md5 auth-length rfc`. The Packet Length is
  RFC 4822's. Each sender's sequence numbers start at 0 and go up by one
  a message.
- RIPng: multicast updates go with hop limit 255. The unicast response
  to a request went with 64, which RFC 2080 2.4.2 allows.

## Interop in stages, and receive policies

routescope's `docs/design/protocol-conventions.md`, amendments 1 and 2
(approved 2026-12-08, routescope #519), hold in every protocol
repository:

- **Wire interop while a feature is built.** One small required test
  in `test/interop`: each side originates the feature's information
  where it supports it, and each reads the other's. LSDB entries for
  OSPF and IS-IS; routes and attributes for BGP; the session and its
  negotiated detection time for BFD; frames both ways against the
  kernel's VTEP for VXLAN. The feature's spec says which case applies:
  a peer implements it in a release (this test); no peer does (a
  wire-format test against the RFC's encoding instead, peer interop
  recorded as unverified); or nothing changes on the wire (no new wire
  test).
- **Correctness from our own tests**: the catalog, the test tiers, our
  own router in namespaces. FRR is not the reference.
- **The required gate.** Every interop test already in CI stays. A
  feature that claims mixed-vendor forwarding or failover has one
  required test of that claim.
- **FRR's behaviour last.** FRR as the router under test, and the
  fault matrix's peer columns, run only when the feature's spec selects
  them, as its last step. The matrix marks each peer column run,
  deferred or skipped; our own receiver's column is required. What
  this finds in FRR is recorded, not chased.
- **What ran is recorded**: each CI job prints the digest of each FRR
  image it pulls and the version of native FRR. Images stay named by
  tag; one is pinned by digest only if a printed digest shows its tag
  moved.
- **Receive policies** keep decoding, a finding's disposition and
  permission to change state apart. `:rfc` and `:lenient` change
  protocol state the same way; `:lenient` only logs and captures more.
  `:strict` escalates a finding only where its rule allows a choice
  (RFC 7606 section 3 fixes the action for some BGP attributes).

For RIP:

- The wire test is routes learned and withdrawn both ways against
  FRR's `ripd`, RIP-2 with a Next Hop, RIP-1 across a classful
  boundary, a Request answered. The codec's half is built
  (`test/interop/frr_codec_test.rb`, #4); the daemon's is
  `test/interop/frr_wire_test.rb` (#15).
- RIP claims mixed-vendor convergence, so one required test holds that
  claim: rip4rd and FRR on one ring, one link fails, the routes move
  (`test/interop/frr_ring_test.rb`, #15).
- FRR's behaviour is the design's step 10, after the gate; it may be
  deferred or skipped.
- `:strict` escalates only `too_many_entries`, the one rule whose
  action RFC 2453 leaves open.

## Running tests

```sh
bundle exec ruby test/run_unit.rb
bundle exec ruby --enable-frozen-string-literal test/run_unit.rb
bundle exec ruby test/run_functional.rb
bundle exec ruby test/run_alone.rb
```

`run_alone.rb` runs each unit and functional test file in a Ruby of its
own, so a file that leans on another file's `require` fails;
`run_unit.rb` and `run_functional.rb` load theirs in one process, where
that goes unseen. CI runs all four; `bundle exec rake` runs the unit,
functional and alone runs.

`test/fixtures/` holds FRR's captures. `test/fixtures/record-frr.sh`
records them again: two FRR containers on a Docker network of their own,
captured on its bridge. It needs Docker and `sudo tcpdump`.

The interop tier runs against FRR's `ripd`, natively, in network
namespaces, as root:

```sh
sudo env "PATH=$PATH" bundle exec rake interop
```

A case omits without root or FRR unless `RIP4R_REQUIRE_FRR` is set;
CI's `interop (root, FRR's ripd)` job sets it. `test/support/frr_rip.rb` is the
harness, after isis's `frr_lab.rb`, and `test/support/rip_peer.rb`
holds our UDP port 520. Ubuntu confines `ripd` with an AppArmor
profile that allows only FRR's default paths, and the harness uses its
own; CI unloads the profile on its runner. On ospflab the profile is
loaded, so the tier omits there unless the owner unloads it.

FRR 10.5.1, configured through `vtysh` right after its daemons start,
sometimes keeps `router rip` and drops the lines after it from some
point on: 2 rounds of 60 in its container, none of 60 after a 2 s
pause. Both harnesses therefore check FRR's running configuration and
send the lines again while some under `router rip` are missing
(`FrrRip.configure_kept`), and say so on stderr; sent again, the lines
were kept in the 2 rounds of 100 that dropped them.

`test/interop/daemon_test.rb`, `kernel_test.rb`, `links_test.rb`,
`config_test.rb`, `capture_test.rb`, `sim_test.rb` and
`fault_matrix_test.rb` need root but no FRR: `rip4rd` in namespaces, on
port 520, with the kernel, with links that fail, with commits, captured
live (tcpdump too), and against `rip4r-sim`, 3 to 30 s each; the fault
matrix about 90 s. They run on ospflab with the profile loaded, and alone:

```sh
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/kernel_test.rb
```

## Rules for agents

- Work on a branch named `claude/<short-topic>`, **into `develop-rip4r`**
  ("Branches", above). Never push to `master` or `develop-rip4r`.
- Update a branch by rebasing on `origin/develop-rip4r` and pushing
  with `--force-with-lease`. Do not merge `develop-rip4r` into it.
- Do not stack a pull request on another one's branch.
- One topic per pull request. Small diffs.
- Run the full unit suite before opening a pull request. All tests
  must pass.
- New behaviour needs a test. A fix needs a test that failed before it.
  **Check that the proof proved something:** break the code on
  purpose and see the test fail. Commit before you break it.
- Nothing is merged without the owner's explicit word.
- Larger work starts with a design in routescope's `docs/design/`,
  approved by the owner before any code.
- Cite the RFC section in a comment when you write wire format logic.
  Open the RFC and check the section against its text. Never cite from
  memory. The RFCs are in routescope's `specs/rfc/`.
- Measure rather than recall: what a router sends, what tcpdump prints.
- Work out what the code was built to do before concluding it is
  wrong. Say "I do not know why this is like this" until you know.
- Do not delete or weaken a test to make a change pass.
- If you find a bug you are not fixing, list it in the pull request.
- Keep this file true in the pull request that makes it false.
- Nothing about routescope's cloud plans goes in this repository: not
  its documents, this file, branches, commits or pull requests. It is
  public.
- Write in plain, short sentences: code comments, documents, pull
  requests.

## Sharing ospflab with other sessions

Many sessions work on ospflab at once, each on its own topic. These
rules keep one from undoing another's work: rebuilding an image under a
lab, stopping a gate halfway, editing a lab's files. The reasons are in
routescope's `docs/design/shared-vm.md` (approved 2026-11-22).

1. **An image tagged `:latest` is master.** `~/routescope/tools/vm-update.sh`
   builds it from master. To run a branch or a commit, `develop-rip4r`
   included, build it under its own tag, `NAME:SHORTSHA`, with
   `~/routescope/tools/vm-build REPO REF --for PURPOSE`, and remove it with
   `--rm` when its runs are done (routescope `docs/vm-build.md`). Never
   build `NAME:latest` from a branch.
2. **The checkouts in `~` stay on main or master.** vm-update pulls them.
   Branch work happens in worktrees, never in `~/REPO`.
3. **Do not edit `~/labs`.** To run a lab on another image or with other
   files, `routescope-labs fork LAB NAME` copies it to `~/labs/local/NAME`
   under a lab name of its own, so its containers do not collide with the
   original's. Edit the copy, and `routescope-labs retire NAME` when done.
4. **Take the VM's lock around what disturbs others**,
   `~/routescope/tools/vm-lock` (routescope `docs/vm-lock.md`):
   - `exclusive` to restart Docker or routescope, or to stop or redeploy
     a lab you did not start. vm-update takes it itself.
   - `shared` for a gate or a scenario run.

   Run it as the VM's user, with `sudo` inside the command. It waits up
   to 15 minutes; when it gives up (exit 75), ask the user before trying
   again.
5. **A gate's containers have the names of routescope's copy of its
   lab**, `clab-LAB-NODE`. Until the gates run under a name of their own,
   stop routescope's copy through routescope before a gate, and start it
   again after, both under the lock.
6. **A lab run outside routescope** (one only on a branch, deployed by
   hand) is named in `~/vm-changes.md`, with the folder it came from.
7. **Each entry in `~/vm-changes.md` names the session** that made it.

On ospflab, the AppArmor profiles of some FRR daemons are loaded. Any
AppArmor change needs the owner's word; run FRR from its image there.

## Where the work is going

The steps are in routescope's `docs/design/rip.md`, "Work". Each is a
pull request with its tests, into `develop-rip4r`.

| Step | Status |
| --- | --- |
| 1. The codec: messages, the entry kinds, both authentication kinds, `Validation`, the `to_hash` catalog, `docs/building-objects.md` | Built, #1 |
| 2. `Router` on a manual clock: the table, input and output, timers, triggered updates, split horizon | Built, #3 |
| 3. `Fault` and `Behaviour`, the functional tier | Built, #7 |
| 4. `rip4rd` and `rip4r-cli`, netlink, `rip4r capture`; the wire check and the mixed-vendor test with FRR's `ripd` | In seven parts, below; 4a built, #8; 4b, #9; 4c, #10; 4d, #11 and #12; 4e, #13; 4f, #14; 4g, #15 |
| 5. `rip4r-sim` and the fault matrix against `rip4rd` | Built, in two parts, below: #16, #17 |
| 6. Cryptographic authentication: keyed MD5, HMAC-SHA1, then SHA-256 to 512; several security associations | In four parts, below; Built, in four parts, below: #18, #19, #20, #21 |
| `develop-rip4r` into `master` | Done, #22 (0a12952) |
| 7. routescope: the integration, then its views | The image opened as #24, for the integration |
| 8. rip-lab and rip-frr | Not started |
| 9. RIPng: the daemon, next hops, MTU, `ripngd` both ways | Not started |
| 10. FRR's behaviour: its column of the fault matrix | Last; may be deferred or skipped |

Later, each with its own design: RIP as a PE to CE protocol in bgp4rd's
VRFs (RFC 4364 section 7), and RIP on demand circuits (RFC 2091).

### Step 4, in parts

Step 4 is large, so it goes in seven pull requests into `develop-rip4r`,
each with its tests, in this order. Links, 4d, was split from the
kernel writer when 4c was built, to keep one topic a pull request.

| Part | What | Status |
| --- | --- | --- |
| 4a | The daemon without sockets: the file, `Core`, events, the `Runner`, the API, the client, `rip4r-cli`, `Loopback` | Built, #8 |
| 4b | UDP sockets per interface (`SO_BINDTODEVICE`, 224.0.0.9 joined), the `rip4rd` program | Built, #9 |
| 4c | The kernel writer: netlink, protocol 189, metric 120, only its own routes, tested beside a static and an OSPF route | Built, #10 |
| 4d | Links: an interface that loses carrier or goes away, from netlink's link events, as ospfd's `LinkWatch` | Built, #11 |
| 4e | `config.*`: a candidate, compare, commit and rollback, as bgp4rd's | Built, #13 |
| 4f | `rip4r capture` | Built, #14 |
| 4g | The wire check and the mixed-vendor convergence test with FRR's `ripd` | Built, #15 |

### Step 5, in parts

As bfd4r's step 5 (bfd4r #7 and #8): the injector first, then the
matrix it runs.

| Part | What | Status |
| --- | --- | --- |
| 5a | `rip4r-sim`: crafted messages, catalog faults, a neighbor with routes and scripts, its HTTP API and program, `docs/sim.md` | Built, #16 |
| 5b | The fault matrix: every catalog entry and behaviour against `rip4rd` in namespaces, `docs/fault-matrix.md` held by a unit test | Built, #17 |

### Step 6, in parts

As step 4: the library first, then the Router, then the programs, then
the wire against FRR, which is the step's gate.

| Part | What | Status |
| --- | --- | --- |
| 6a | `RIP::SecurityAssociation` and `RIP::KeyChain`: keyed MD5 and HMAC-SHA1, -256, -384 and -512, sign and verify, lifetimes and rollover; FRR's MD5 recordings and our own HMAC fixtures | Built, #18 |
| 6b | The Router: keys on an interface, a non-decreasing sequence number per association, receipt by Key ID, the last sequence number per association and sender, lost connectivity (2.3.2 (6)), security events; the catalog's `key_id_unknown` and `seq_decreasing` in the functional tier | Built, #19 |
| 6c | `rip4rd` and `rip4r-sim`: keys in the file, masked; the neighbor and faults with real digests; the fault matrix's two rows run | Built, #20 |
| 6d | Password and MD5 on the wire against FRR's `ripd`, both ways, each a required check; HMAC recorded as unverified | Built, #21 |

### Step 2, as built

Where RFC 2453 leaves a choice, or `rip.md` says less, the Router does
this. Each has a test in `test/unit/router_test.rb`.

- The first triggered update goes at once; the random 1 to 5 s is the
  hold after it, in which further changes wait for one update (3.10.1:
  "After a triggered update is sent, a timer should be set").
- A regular update clears the change flags, as a triggered one does:
  it said everything.
- A triggered update sends every changed route, a poisoned one too;
  3.10.1 allows leaving it out.
- Split horizon applies to routes learned on the interface, not to its
  connected network.
- A connected or redistributed route is never replaced by a learned
  one while it is in service. Withdrawn, or its interface down, it is in
  deletion at metric 16, and a lower metric from another router replaces
  it at once (3.9.2); before #6 it waited the 120 s of collection.
- From the router a route came from, a new next hop or tag at the same
  metric is adopted, as a new metric is.
- A RIP-2 entry's host bits past its mask are cleared; a mask that is
  not contiguous makes the entry ignored; a mask of zero is read as
  RIP-1 (4.3).
- A RIP-1 address with nothing set past its natural mask is the
  classful network, even inside the receiver's network (3.7: "128.6.0.0
  is a network number").
- The clock and the scheduler are bfd4r's, copied from isis, and so are
  their tests, from Minitest to test-unit.

### Step 3, as built

Each has a test in `test/unit/fault_test.rb`, `behaviour_test.rb` or
`test/functional/`.

- The catalog has one entry per `Validation` finding, 22, each making
  that one finding and no other, read back from its octets. An entry
  that ignores one entry, or uses the sender as next hop, carries a
  correct route beside it, so a receiver is seen to keep that one.
- What the receiver knows (its port, source, switches, password, Key
  IDs) is the entry's context: `Fault.context` gives it as
  `Validation.check`'s keywords.
- Six entries do not reach our Router yet, each named with its reason
  in `test/functional/faults_test.rb`: the two keyed digest ones wait
  for step 6, the four RIPng ones for step 9.
- A `Behaviour` wraps a correct `Router`, as ldp4r's wraps an `Lsr`,
  and its timing counts from `start`. `Router#send_table` sends the
  table now, for poison and storm; `Router#next_update` says when the
  regular update is due.
- `no_split_horizon`, measured: when our route fails and our triggered
  poison is lost, we adopt its route back to us. Our poisoned reverse
  then breaks the loop in 1.1 s, simple split horizon only when its
  route times out, about 175 s later, and with ours off too the two
  count to 16 in 17 s (3.4.2, 3.4.3). When our poison gets through,
  nothing loops whatever our split horizon. `rip.md`'s table says our
  poisoned reverse "alone prevents no loop"; RFC 2453 3.4.3 and the
  measure say it breaks a loop of two at once.
- It found a step 2 bug, fixed apart in #6: a withdrawn local route
  refused a learned one for the 120 s of its collection.

### Step 4a, as built

Each has a test in `test/unit/daemon/`, `test/functional/daemons_test.rb`
or `test/functional/api_test.rb`.

- The daemon is split as bfd4r's, since both run on a scheduler:
  `Core` has no sockets or threads and runs on a manual clock;
  `Runner` is the one thread that owns it; `Api` runs every call on that
  thread. `events.rb`, `runner.rb`, `api.rb`, `client.rb`, `cli.rb` and
  `logging.rb` are bfd4r's, with RIP's methods and kinds.
- The file is YAML, and an unknown key is refused by name:
  `socket`, `interfaces` (each `Router#add_interface`'s keywords),
  `timers`, `halfway`, `policy` and `redistribute`.
  `show.configuration` gives each password and key as `redacted`, as
  ldp4rd does.
- The API answers `api.info`, `show.routes` (one `prefix` or all,
  each with its `timer` and `expires_in`), `show.neighbors` (a router
  heard, by interface and address, with its messages and its findings
  by name), `show.interfaces` (with sent and received counts),
  `show.configuration`, `show.counters` and `clear.routes`, and streams
  `events.subscribe`. The event kinds are `route`, `finding`,
  `neighbor`, `config`, `kernel`, `security` and `overflow`, in bgp4r's
  shape with `peer`.
- A message shorter than 4 octets is not a message, so no `Validation`
  finding names it; the daemon counts it as `too_short` on its
  neighbor and in `show.counters`.
- `clear.routes` is `Router#clear`: every learned route starts its
  deletion, so the neighbors hear it go, and a whole-table request goes
  on every interface (3.9.1). The answers bring the routes back at
  once, since a route in deletion takes any lower metric.
- `config.*`, rip.md's candidate and commit, is part 4e. `rip4rd`
  itself comes with the sockets, part 4b.

### Step 4b, as built

Each has a test in `test/unit/daemon/udp_test.rb`, `runner_test.rb`,
`core_test.rb`, `test/functional/programs_test.rb` or
`test/interop/daemon_test.rb`.

- One socket per interface on 0.0.0.0, port 520, bound with
  `SO_BINDTODEVICE` and joined to 224.0.0.9 on that interface, as
  ldp4r's Hello sockets. Measured on Linux 7.0 in two namespaces: a
  multicast, a subnet broadcast and a unicast each reach the one socket
  of the interface they came in on, once.
- Our multicast does not come back (`IP_MULTICAST_LOOP` off), but our
  broadcast does, so what comes from the interface's own address is
  dropped before the Router.
- An interface the file names that is not there yet waits, and is tried
  again every second on the scheduler, since no thread may sleep;
  `show.interfaces` gives it as `waiting` with the kernel's reason.
  containerlab adds a container's links after it starts. Once open, it
  asks its neighbors for their tables (3.9.1), as at start; the Router
  does so for any interface added after start.
- A link that goes away later, or loses carrier, is part 4d's: netlink
  (built, below).
- A message that raises leaves the Runner's loop running: it is counted
  as `receive_errors` and logged. Before, the loop ended and every API
  call waited for ever.
- `rip4rd` sets its INT and TERM traps before its API answers, so a
  TERM while it starts still runs its cleanup. bfd4r's Server sets them
  after; it is noted in #9.
- `-p PORT` gives another UDP port, for a test without root; port 520
  needs root, and `SO_BINDTODEVICE` has needed none since Linux 5.7.

### Step 4c, as built

Each has a test in `test/unit/kernel/`, `test/unit/daemon/core_test.rb`
or `test/interop/kernel_test.rb`.

- `Kernel::Netlink` is ospfv2's `Fib::Netlink`, IPv4 with one next hop,
  its clock given (the time guard). `Kernel::Writer` follows ospfd's
  `Fib::Manager` from the Router's events: `:add` and `:change` put a
  learned route in service in, `:down` takes it out, and `:gone` does
  nothing more. A connected or redistributed route stays out.
- A new RIP metric alone writes nothing: the kernel's metric is 120
  whatever RIP's is. A new next hop is a replace of our own route.
- A refused add, or a delete that did not happen, is tried every 5 s
  and said once, as a `kernel` event; `show.routes` gives each route's
  `kernel` state, `installed` or the refusal, and `show.kernel` the
  writer's counts.
- After a restart, routes of protocol 189 left in the kernel are kept
  for the Router's timeout, 180 s or the file's: by then every neighbor
  has sent its table. A route wanted again is replaced in place; the
  others are deleted when the hold ends. ospfd holds until it has
  converged; RIP has no such moment, so the timeout stands for it.
- On TERM, every route of ours leaves the kernel, as FRR's ripd's do.
- The root test runs two `rip4rd` in namespaces, with a static route at
  our metric, an OSPF route at 110 and a route left by an earlier
  rip4rd, about 30 s. A writer that replaced instead of adding fails it
  and the unit tests both (checked by mutation).

### Step 4d, as built

Measured first, on Linux 7.0 with a veth pair in two namespaces: the far
end set down leaves our `IFF_UP` and takes `IFF_RUNNING`; our end set
down takes both; a deleted link is gone from `getifaddrs`. Each change
comes as a netlink link message, `RTM_NEWLINK` or `RTM_DELLINK`.

- `LinkWatch` is ospfv2's: a netlink socket in the link group, read on
  its own thread, joined without privilege. A link message pushes
  `:links` on the Runner's queue; the message is not decoded, since the
  Core reads the flags again (`Udp#link`).
- An interface in service whose link is not running goes down at once:
  `Router#interface_down`, so its routes leave the kernel and the other
  interfaces get them at 16 (3.8), not when they time out 180 s later.
  Its socket closes, since a link made again has another index; it
  waits, with the reason (`no carrier`, `administratively down`, `not
  there`) in `show.interfaces`, and comes back on the next link message
  or the retry every second, asking its neighbors for their tables.
- The kernel writer reads the interface indexes again on a link
  message, and tries what it was refused. Found by `links_test.rb`: a
  link made again kept its old index, and the kernel refused the route
  with `Network is unreachable`.
- `test/interop/links_test.rb`, as root, about 15 s: carrier lost, the
  route leaves the kernel in under 2 s; carrier back; the link deleted
  and made again; our end set down. Without `LinkWatch`, three of its
  four tests fail (checked by mutation). `kernel_test.rb` now uses the
  same lab helper, `test/support/rip4rd_lab.rb`.
- `LinkWatch#start` looks at every link once it has subscribed. rip4rd
  opens its interfaces first, and a carrier lost between the open and
  the subscribe sent no message the watch read; the retry looks only at
  interfaces still waiting, so the routes went only on the timeout.
  Found by review after #11; `runner_test.rb` failed first.

### Step 4e, as built

Each has a test in `test/unit/daemon/candidate_test.rb`,
`set_lines_test.rb`, `api_test.rb` or `test/interop/config_test.rb`.

- The methods and their answers are bgp4rd's, which routescope's Config
  pane reads: `show.configuration` with `format: set` and `candidate:
  true`, `config.changed`, `compare`, `replace`, `load`, `discard`,
  `commit` (`check`, `comment`), `history` and `rollback`. Without
  `format`, `show.configuration` answers the mapping, as before.
- Set lines are the file's paths, a redistributed route named by its
  prefix: `set redistribute 10.9.0.0/16 metric 2`. A quoted word stays a
  word, so a password `"1234"` is not a number.
- The candidate is always a file rip4rd would read, defaults in: lines
  that Config refuses leave it, and a key left out compares the same as
  one at its default.
- A password or a key sent back as the mask keeps the running one
  (rip.md); a changed one shows masked in `compare`. No secret leaves
  the API.
- A commit applies a redistributed route at once, adds or takes away an
  interface, and takes an interface down and up for its own keys, said
  in `warnings`. A key the Router or the kernel writer reads once
  (`socket`, `timers`, `halfway`, `policy`, `kernel`) refuses the
  commit, by name and why, and nothing is done.
- A commit changes the running rip4rd, not its file; 20 rollbacks are
  kept. The Candidate lives in the Core, on the loop's thread, so it
  needs no lock, where bgp4rd's has one.
- A commit that sent no new redistributed route fails the unit and root
  tests both (checked by mutation).

### Step 4f, as built

Each has a test in `test/unit/capture/`, `test/unit/capture_test.rb` or
`test/interop/capture_test.rb`.

- `rip4r capture -i IF | -r FILE` is bfd4r-capture's program for RIP:
  tcpdump into a classic pcap reader, one JSON line a packet in
  routescope's envelope, the capture line first once tcpdump's header
  is read (capture-several.md, contract 2), and an error as a line with
  exit 1. routescope runs it as `IMAGE capture -i IFACE`; the image is
  step 7's.
- RIP is found by either UDP port, 520 or 521: a query from another
  port gets its answer sent back to that port (3.9.1).
- `to_capture` on Message, each Entry and each Auth: every bit of a
  packet is in one field whose value is what its octets hold, checked on
  every catalog entry and every frame of FRR's six captures
  (`test/support/capture_check.rb`, bfd4r's). A keyed digest's entry
  shows the Packet Length the wire holds, not `Auth::Crypto#to_s`'s,
  which is the entry alone's.
- A frame's errors are what `Validation.check` finds from the frame
  alone: source, port, hop limit. FRR's frames have none.
- A frame never raises: cut at every length, and 200 of random octets.
- Found while writing the tests: a pcap file not there was reported as
  "tcpdump is not installed here", since the rescue of `ENOENT` covered
  the whole of `source`. bfd4r's `bfd4r-capture` has the same; not fixed
  there.
- CI's root job installs tcpdump with FRR and iproute2.

### Step 4g, as built

`rip.md`'s two step 4 gates, in `test/interop/frr_wire_test.rb` and
`frr_ring_test.rb`. They need FRR, so they omit on ospflab while
`ripd`'s AppArmor profile is loaded, and run in CI's root job, on FRR
10.5.1 on 2026-12-14.

- `Rip4rdLab#frr` starts FRR's mgmtd, zebra and ripd in a lab's
  namespace, as `frr_rip.rb` does, with its lines in configure mode;
  `frr_route`, `vtysh` and `forward` go with it.
- Wire, rip4rd against ripd: each learns the other's routes with their
  metrics, into both kernels; FRR's next hop 10.0.12.3, a redistributed
  kernel route, is the next hop in rip4rd's kernel, not FRR (4.4);
  each withdraws at 16 well before a timeout could; over RIP-1 each
  learns the other's natural network across a classful boundary; and a
  whole table request is answered both ways, seen in a capture.
- rip4rd sends no Next Hop of its own: it advertises 0.0.0.0, as 4.4
  allows. FRR reading a Next Hop is the codec's test.
- Measured on CI with FRR 10.5.1: ripd sends no summary of a subnet of
  another classful network over RIP-1. Its log says "RIPv1 mask check,
  172.20.1.0/24 considered for output" and nothing more, where 3.7 asks
  for the network as a whole. So the test gives FRR a network at its
  natural mask. rip4rd's summary, 172.16.5.0/24 sent as 172.16.0.0, FRR
  learns.
- Mixed vendor: rip4rd at A and C, FRR at B and D, on a ring. B-C fails
  (C's end set down, so B loses carrier); A's route to C's network moves
  from B to D, metric 3 to 4; the old next hop leaves A's kernel and
  B's; A pings C over D, and `ip route get` says through D; the link
  comes back and so does the path. The path moved in 1.3 s and 3.8 s on
  CI's first two runs.

### Step 5a, as built

Each has a test in `test/unit/sim/`, `test/functional/sim_test.rb`,
`sim_program_test.rb` or `test/interop/sim_test.rb`.

- `rip4r-sim` is bfd4r-sim's shape with RIP's paths: `POST /api/send`,
  `fault`, `neighbor`, `behave`, `routes` and `stop`, and the reads
  `status`, `sent`, `received`, `catalog` and `events`. A POST carries
  `X-RIP4R: routescope`. `docs/sim.md` lists them, held to the code by
  `test/unit/docs/sim_test.rb`.
- The neighbor is a `Router`, or a `Behaviour` over one, on the sim's
  scheduler, on rip4rd's `Udp`: port 520 bound only while it runs. Its
  sends go out while no script runs, its script's while one does.
- `Behaviour#stop` ends a script: what it scheduled does nothing more,
  and the Router sends unchanged.
- A crafted message goes from a socket of its own, from the sim's
  address and any port, with any TTL; with a source not its own, from a
  raw socket (root), its IP and UDP headers built in `Sim::Wire`.
  Measured on Linux 7.0: a forged source off the link arrives, multicast
  and unicast, only with the receiver's reverse-path filter off; on,
  strict or loose, its kernel drops it. CI's first run of #16 failed on
  this: Ubuntu turns the filter on, ospflab has it off, so the lab sets
  it (`Rip4rdLab#rp_filter`). The receiver's own address as source never
  arrives, so `source_is_own` cannot be shown over the wire.
- A fault answers what the receiver must be set to for it
  (`receiver`): a password, RIP-1 only. The RIPng entries are refused
  until step 9.
- `Runtime::Loop` is the sim's one thread, bfd4r's; rip4rd's `Runner`
  stays as it is, its loop bound to the Core.
- `test/support/sim_pair.rb` joins an injector and a Core in memory, on
  one manual clock. `Rip4rdLab#rip4r_sim` starts the sim in a
  namespace, and `sim` calls its API from inside it.

### Step 5b, as built

- `test/interop/fault_matrix_test.rb` sends every entry of
  `RIP::Fault::CATALOG`, and a correct response as the control, to a
  fresh `rip4rd` set up as the entry asks, and reads its counters, the
  findings it named on the sender and its kernel. `rip4rd` must do what
  the RFC expects, and name the entry's finding. The RIPng entries wait
  for step 9 and the keyed digests for step 6: "not run". With
  `RIP4R_MATRIX_DOC` it writes `docs/fault-matrix.md`;
  `test/unit/docs/fault_matrix_test.rb` fails when the catalog or the
  behaviours gain or lose a row there, or a cell differs from the RFC.
  `test/support/fault_matrix.rb` holds the words and the rendering.
- `source_is_own` is "not received": the receiver's kernel drops a
  message from its own address before `rip4rd` reads it (5a).
- It runs each of `RIP::Behaviour`'s scripts over the wire, rip4r-sim
  on both of `rip4rd`'s links, timers 5, 15 and 10 s. Measured: a
  route of a silent neighbor goes to 16 after 15.1 s and is gone 10.0 s
  later; poison takes it in 0.2 s and its repeats leave the 10 s; a
  route back from a neighbor without split horizon is never taken once
  the poison went through; with the 3.9.2 heuristic an equal route
  replaces a quiet one 8.6 s after it went quiet, without going to 16;
  a storm of 37 updates in 3 s leaves the route as it is.
- `storm` reads its own route through the storm, not `rip4rd`'s count
  of triggered updates: two runs in four counted one, for the previous
  script's route timing out after its neighbor stopped.
- `flap` over the wire: s is a correct router, so its own triggered
  updates are held 1 to 5 s, and a withdrawal and a give-back 0.5 s
  apart can merge in s before they leave; a first run saw no change at
  `rip4rd`. So the period is 2.5 s, and the cell counts the changes
  `rip4rd` saw against its triggered updates. The 1 to 5 s itself is
  held on a manual clock by `test/functional/behaviours_test.rb`.

### Step 6a, as built

Each has a test in `test/unit/security_association_test.rb`.

- Keyed MD5 is RFC 4822 2.4 as written, measured on FRR 10.7.1's
  recordings (`test/fixtures/frr-md5*.pcap`, key `secret`): MD5 over
  the packet up to the trailer's 0xFFFF 0x0001, then the key padded to
  16 octets. Every recorded packet verifies, and signing FRR's message
  again with its Key ID and sequence number gives FRR's octets back.
  FRR's default Auth Data Length, 20, and `auth-length rfc`'s 16 give
  different digests, since the field is hashed; we send 16.
- FRR starts its sequence number at 0 and adds 1 a message, the
  recordings show; 6b's Router is to do the same, as 2.3.2's "NOTA BENE"
  asks of a router that kept no count.
- HMAC is 2.5 as written, held to FIPS 198 computed by hand in the
  test, with keys shorter than L, of L, between L and the block size,
  and longer. 2.5's Ko hashes a key longer than L, where HMAC's own
  rule hashes only one longer than the block: between the two they
  differ, and the test shows it.
- `test/fixtures/rip4r-hmac.json` holds one signed message per
  algorithm, our own encoding, recorded as unverified: no peer we have
  speaks HMAC-SHA (rip.md, step 6).
- A `KeyChain` sends with the valid association whose sending began
  last, so a new key takes over when its lifetime begins (3.2), and
  receives with the one the Key ID names, never another. When every
  association has expired, the last to send is used still and the
  caller told, for a security event (5.1 (2)).
- Not built: sending with both keys during a rollover until every
  neighbor uses the new one (5.1 (1), a SHOULD), and the "fail secure"
  switch (5.1, a SHOULD). Each waits for the owner's word.

### Step 6b, as built

Each has a test in `test/functional/keys_test.rb` or `faults_test.rb`.

- An interface takes `keys:`, a `KeyChain` or its associations, and
  not with `password:` too. A version 2 message out of it is signed
  with the association `KeyChain#for_send` picks, its sequence number
  from 0, one more each message, per interface and Key ID, never past
  the field's largest. With no association begun nothing is sent, and
  `unsigned` counts it.
- On receipt, `Validation.check` is told the Key IDs accepted now, a
  digest checked by the Key ID's association alone, the sender's last
  sequence numbers, and whether its connectivity was lost: no route
  from it in service (RFC 4822 2.3.2 (6)). An accepted message's
  sequence number becomes the last, per interface, sender and Key ID
  (2.3.2 (7)).
- Measured on the manual clock: while the sender's routes are in
  service an older sequence number and 0 are both discarded; once they
  expired, 0 and a higher number are taken and a lower non-zero one is
  still discarded. A rollover with overlapping lifetimes moves the
  sends from Key ID 1 to 2 when 2's lifetime begins, the new key from
  0, and the route never leaves.
- `:security` is a new Router event, said once until a valid key
  sends again: `no_key`, or `last_key_expired` when the last
  association is used past its lifetime (5.1 (2)). rip4rd publishes it
  from 6c.
- The Router reads the time of day from its scheduler's clock, `wall`,
  for the lifetimes; "Time and execution" names that one use.
- `Fault::KEY`, keyed MD5 with Key ID 1, signs a catalog message that
  carries its Key ID on the wire, so `seq_decreasing` reaches the
  sequence number past the digest a receiver checks first. The
  functional tier now reaches both keyed entries; before them, the peer
  sends a signed message at the entry's last sequence number.
- 25 entries with a keyed digest's trailer pass 512 octets (24
  entries, the authentication entry, then 4 and 16 to 64 octets of
  trailer). RFC 4822 says nothing of it; 6d measured FRR and keeps a
  signed message within 512 octets.
- rip.md's "zero shown with split horizon off and stopped with it on"
  after route expiry is not understood here, and so not built as a
  test: the tests above show zero refused while routes live and taken
  once they expired.

### Step 6c, as built

Each has a test in `test/functional/daemon_keys_test.rb`,
`sim_test.rb` or the fault matrix.

- rip4rd's file gives an interface `keys`, a mapping of Key IDs, each
  with `algorithm`, `key` and the four lifetimes as ISO 8601 times
  with their zone. `RIP::KeyChain.options` reads that mapping for the
  file and for rip4r-sim alike, and its errors name the Key ID.
- `show.configuration`, its set lines and `compare` give each key as
  `redacted`; `show.interfaces` gives the Key IDs and algorithms. A key
  sent back as the mask keeps the running one. In set lines a Key ID
  is a path word, `set interfaces eth1 keys 1 key ...`: a path's words
  are read back as Strings, so they are quoted only for a space or a
  quote.
- A commit that changes an interface's keys alone changes them in
  place (RFC 4822 3.1), with no warning: the interface stays up, its
  routes stay, and its sequence numbers go on. Any other change takes
  the interface down and up, as before.
- `security` is an event kind of rip4rd and rip4r-sim, at `warn`;
  the last key's expiry names the interface and Key ID (5.1 (2)).
  `api.info`'s `event_kinds` gains it.
- rip4r-sim's neighbor takes `keys`, and its status shows the Key IDs
  and algorithms. `send` takes `sign`: a message from its fields,
  signed with the key, algorithm, Key ID and sequence number given.
  `poison` signs its poisoned message again through `Router#sign`;
  before, the digest would have covered the old metrics.
- A keyed catalog entry is sent with what the receiver must have heard
  first (`Fault.before`): `seq_decreasing` after a message signed at
  sequence 10, carrying `Fault::BEFORE_ROUTE`, 10.2.0.0/16. `fault`
  answers the receiver's `keys` (`Fault.keys`, the catalog's test key).
- The fault matrix runs its two keyed rows against rip4rd, set up with
  that key: both discarded, as RFC 4822 2.3.2 expects
  (`docs/fault-matrix.md`).

### Step 6d, as built

`test/interop/frr_auth_test.rb` runs `rip4rd` and FRR's `ripd` in two
namespaces with 60 routes more on each side, so the messages are full.
Each case is a required check: CI sets `RIP4R_REQUIRE_FRR`.

- Both learn every route with a password, and with MD5 on Key ID 7, in
  FRR's default Authentication Data Length, 20, and its `auth-length
  rfc`, 16, the one RFC 4822 2.4 gives and `rip4rd` sends. Each reads
  the other's.
- FRR 10.7.1 sends its request at start with no authentication entry,
  on an interface with authentication too (`ripd.c`,
  `rip_request_send`). `rip4rd` discards it as `auth_missing`, as RFC
  2453 5.2 asks of a router that authenticates, and FRR learns our
  routes from our next regular update. Its own updates are signed and
  never refused. Seen in CI's first run of the test (run 49755039010).
- A wrong password, a wrong MD5 key and a Key ID the other side lacks
  are refused both ways: FRR counts them in its BadPackets, `rip4rd`
  names `auth_failed` or `key_id_unknown` on the neighbor.
- Measured with two FRR 10.7.1 containers (2026-12-16): with MD5, FRR
  sends 23 routes a message, 504 octets, and counts a message of ours
  of 24 routes, 524 octets, as bad, where it learns one of 23.
  RFC 1058 3.1 limits a message to 512 octets; RFC 2453 counts 25
  entries instead, and RFC 4822 says nothing of the trailer. The Router
  now keeps a signed message within 512 octets: 23 routes with MD5 and
  HMAC-SHA1, 22 with -256, 21 with -384 and -512
  (`test/functional/keys_test.rb`). Before it, `rip4rd` sent 24, and FRR
  learned none of a full message's routes.
- HMAC-SHA1, -256, -384 and -512 are unverified against another router:
  FRR has only `text` and `md5`. They rest on 6a's fixtures of our own
  encoding, held to FIPS 198 computed by hand. A router that speaks
  them, a release of one we can run, would verify them.
- On receipt `rip4rd` still takes a message longer than 512 octets, as
  RFC 2453 asks nothing else of it.

### The develop-rip4r branch, as it goes

- 2026-12-14: `develop-rip4r` cut from `master`'s first commit.
- 2026-12-14: step 1, the codec, opened as #1 into `develop`; merged
  the same day (e7a3a3c), its push run green.
- 2026-12-14: `develop` renamed `develop-rip4r`, the owner's naming;
  GitHub moved its protection with it.
- 2026-12-14: step 2, the Router, opened as #3 into `develop-rip4r`.
- 2026-12-14: step 1's codec checked against bgp4r's and ospfv2's
  practices, the owner's reminder; a public `parse`, the `Auth`
  registry and the interop tier opened as #4.
- 2026-12-14: `auth_test.rb` and `entry_test.rb` failed run alone, since
  neither required `rip/message`, as the alignment session found;
  fixed, with `test/run_alone.rb` in CI.
- 2026-12-14: step 3's functional tier found that a withdrawn local
  route refused a learned one for 120 s; fixed apart, as #6.
- 2026-12-14: step 3, `Fault`, `Behaviour` and the functional tier,
  opened as #7 into `develop-rip4r`, after #6.
- 2026-12-14: step 4 split in six parts; 4a, the daemon without
  sockets, opened as #8 into `develop-rip4r`.
- 2026-12-14: #8 merged (d568e5d), its push run green.
- 2026-12-14: step 4b, UDP sockets and the `rip4rd` program, opened as
  #9 into `develop-rip4r`.
- 2026-12-14: #9 merged (5852842), its push run green.
- 2026-12-14: step 4c, the kernel writer, opened as #10 into
  `develop-rip4r`; links split from it as part 4d, so step 4 has seven
  parts.
- 2026-12-14: #10 merged (6472c6c), its push run green.
- 2026-12-14: step 4d, links, opened as #11 into `develop-rip4r`.
- 2026-12-14: #11 merged (857d07d), its push run green.
- 2026-12-14: a review of #11 found a carrier lost at startup, before
  `LinkWatch` subscribes, missed; fixed in its own pull request, #12.
- 2026-12-14: #12 merged (e28b05a), its push run green.
- 2026-12-14: step 4e, `config.*`, opened as #13 into `develop-rip4r`.
- 2026-12-14: #13 merged (be845e4), its push run green.
- 2026-12-14: step 4f, `rip4r capture`, opened as #14 into
  `develop-rip4r`.
- 2026-12-14: #14 merged (1c37ada), its push run green.
- 2026-12-14: step 4g, the wire check and the mixed-vendor test with
  FRR's `ripd`, opened as #15 into `develop-rip4r`.
- 2026-12-14: #15 merged (fe0d48b), its push run green. Step 4 is built.
- 2026-12-14: step 5 split in two, as bfd4r's; 5a, `rip4r-sim`, opened
  as #16 into `develop-rip4r`.
- 2026-12-15: #16 merged (7a10015), its push run green.
- 2026-12-15: step 5b, the fault matrix against `rip4rd`, opened as #17
  into `develop-rip4r`.
- 2026-12-15: #17 merged (61ef985), its push run green. Step 5 is built.
- 2026-12-15: step 6 split in four; 6a, the security associations,
  opened as #18 into `develop-rip4r`.
- 2026-12-15: #18 merged (ada6ecc), its push run green; #17 and #18
  were merged by a job in the parent session on the owner's standing
  word, after every check passed on the head it pinned.
- 2026-12-15: step 6b, keys in the Router, opened as #19 into
  `develop-rip4r`.
- 2026-12-15: #19 merged (5dfbc68) by a job in the parent session on
  the owner's standing word, pinned to its head with every check
  green; its push run green.
- 2026-12-15: step 6c, keys in rip4rd and rip4r-sim, opened as #20
  into `develop-rip4r`.
- 2026-12-15: #20 merged (ba1ea92) on the owner's word, pinned to its
  head with every check green; its push run green.
- 2026-12-16: step 6d, password and MD5 against FRR's `ripd`, opened
  as #21 into `develop-rip4r`. With it step 6 is built, and
  `develop-rip4r` is due to merge into `master`.
- 2026-12-16: #21 merged (3a48450) on the owner's word, pinned to its
  head with every check green. Its push run failed one interop case:
  FRR's kernel routes, redistributed, were gone after `ext0` went down
  and up in FRR's setup. A rerun passed.
- 2026-12-16: `develop-rip4r` merged into `master` as #22 (0a12952),
  on the owner's word, by the parent session.
- 2026-12-16: the test fix, FRR's routes as addresses on `ext0`,
  opened as #23 into `develop-rip4r`; merged (05d8439) on the owner's
  word, its push run green. `master` keeps the old test until the next
  merge.
- 2026-12-16: step 7 needs images, and rip4r had no Dockerfile; the
  image opened as #24 into `develop-rip4r`. routescope's integration
  builds from `master`, so the image reaches it only by a merge into
  `master`.
- 2026-12-16: #24 merged (42239d4) on the owner's word; its push run
  failed `frr_auth_test`'s MD5 case again, now with every route learned
  and FRR's updates every 30 s: FRR had dropped `timers basic`.
  `develop-rip4r` into `master` opened as #25 and held. The harness's
  check of FRR's configuration opened into `develop-rip4r`.
- 2026-12-24: what routescope's views read (its
  `docs/design/rip-views.md`, question 1): `GET /api/info` in
  rip4r-sim, `expires_in` in its status, and a `reason` on a route's
  `down`, opened into `develop-rip4r`; then `develop-rip4r` into
  `master`, for routescope's pin.
