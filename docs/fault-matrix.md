# The fault matrix

What rip4rd does with each crafted message of `RIP::Fault::CATALOG`,
against what the RFC expects, and with each of `RIP::Behaviour`'s
scripts. As bfd4r's and ldp4r's `docs/fault-matrix.md`.

**Generated** by `test/interop/fault_matrix_test.rb` on 2026-12-15, Linux 7.0.0-43-generic,
rip4r 0.1.0, Ruby 3.3.8. Do not edit it by hand; run it again, as root:

```sh
sudo RIP4R_MATRIX_DOC=docs/fault-matrix.md ruby -I. test/interop/fault_matrix_test.rb
```

`test/unit/docs/fault_matrix_test.rb` fails when the catalog or the
behaviours gain or lose an entry this document does not show.

## The faults

rip4r-sim and rip4rd run in two network namespaces joined by a veth
pair: rip4rd at 10.0.12.1/24, rip4r-sim at 10.0.12.2/24. The
receiver's reverse-path filter is off, so a source off the link
reaches it (`docs/sim.md`). Each entry gets a fresh rip4rd, set up
as the entry asks (`receive: rip1`, a password), and one message,
sent to 10.0.12.1 by `POST /api/fault`. Then rip4rd is read: its
counters (`show.counters`), the findings it named on the sender
(`show.neighbors`) and the routes in its kernel, with their gateway.

Every entry carries 10.1.0.0/16, metric 1, beside the one wrong thing.
So:

- **discarded**: rip4rd's discarded counter rose, and it learned nothing.
- **learned**: what reached its kernel, and through which gateway.
- **found**: the findings rip4rd counted against the sender.
- **not received**: rip4rd's received counter did not rise.

"record" means the RFC does not say what a receiver does: the matrix
records it. "not run" says why rip4rd cannot meet the entry yet. A
cell in bold differs from what the RFC expects.

| Case | What | RFC expects | rip4rd |
| --- | --- | --- | --- |
| `valid` | a correct version 2 response, the control | accept (2453 3.9.2) | learned 10.1.0.0/16 via 10.0.12.2 |
| `version_zero` | a response of version 0 | discard (2453 5, 1058 3.4) | discarded; found: version_zero |
| `v1_mbz_nonzero` | a version 1 response with its header's must be zero field set | discard (2453 5, 1058 3.4) | discarded; found: v1_mbz_nonzero |
| `mbz_nonzero` | a version 2 response with its header's must be zero field set | accept (2453 5) | learned 10.1.0.0/16 via 10.0.12.2; found: mbz_nonzero |
| `version_refused` | a version 2 response, to an interface that receives version 1 only | discard (2453 5.1) | discarded; found: version_refused |
| `unknown_command` | a version 2 message of command 9 | record (2453 3.6) | learned nothing; found: unknown_command |
| `too_many_entries` | a response of 26 entries, one more than 25 | record (2453 3.6, 4.1) | learned 26 routes; found: too_many_entries |
| `auth_unexpected` | a password, to an interface with no authentication | discard (2453 5.2) | discarded; found: auth_unexpected |
| `auth_missing` | no authentication, to an interface with a password | discard (2453 5.2) | discarded; found: auth_missing |
| `auth_failed` | the password "wrong", to an interface whose password is "secret" | discard (2453 5.2, 4822 2.3.2) | discarded; found: auth_failed |
| `key_id_unknown` | a keyed digest of Key ID 2, to an interface with Key ID 1 only | discard (4822 2.3.2) | not run: keyed digests are rip.md's step 6 |
| `seq_decreasing` | sequence number 5 after 10, Key ID 1 | discard (4822 2.3.2) | not run: keyed digests are rip.md's step 6 |
| `not_from_rip_port` | a response from port 1520 | discard (2453 3.9.2) | discarded; found: not_from_rip_port |
| `source_not_connected` | a response from 10.9.9.2, off the receiving interface's network | discard (2453 3.9.2) | discarded; found: source_not_connected |
| `source_is_own` | a response from the receiver's own address | discard (2453 3.9.2) | not received: the kernel dropped it |
| `source_not_link_local` | a RIPng response from 2001:db8::2, not a link-local address | discard (2080 2.4.2) | not run: RIPng is rip.md's step 9 |
| `hop_limit_not_255` | a RIPng update multicast with hop limit 64 | discard (2080 2.4.2) | not run: RIPng is rip.md's step 9 |
| `unknown_afi` | an entry of address family 3, before a correct one | ignore the entry (2453 3.6, 5.2) | learned 10.1.0.0/16 via 10.0.12.2; found: unknown_afi |
| `bad_destination` | an entry for 127.0.0.0/8, before a correct one | ignore the entry (2453 3.9.2) | learned 10.1.0.0/16 via 10.0.12.2; found: bad_destination |
| `bad_prefix_length` | a RIPng entry of prefix length 129, before a correct one | ignore the entry (2080 2.4.2) | not run: RIPng is rip.md's step 9 |
| `bad_metric` | an entry of metric 17, before a correct one | ignore the entry (2453 3.9.2) | learned 10.1.0.0/16 via 10.0.12.2; found: bad_metric |
| `next_hop_not_connected` | an entry whose Next Hop 10.9.9.9 is off the network | use the sender (2453 4.4) | learned 10.1.0.0/16 via 10.0.12.2; found: next_hop_not_connected |
| `next_hop_not_link_local` | a RIPng next hop entry of 2001:db8::9, not link-local | use the sender (2080 2.1.1) | not run: RIPng is rip.md's step 9 |

rip4rd does what the RFC expects in every entry it was given.

## The behaviours

Three namespaces: rip4rd, with rip4r-sim on each of its two links,
s at 10.0.12.2 and t at 10.0.13.2. rip4rd's timers are update 5 s,
timeout 15 s and garbage 10 s, so the times are short; RFC 2453 3.8's
are 30, 180 and 120 s. Each script runs on a neighbor of its own, with
a prefix of its own. "We expect" is what the script expects of rip4rd,
held in one process by `test/functional/behaviours_test.rb`; the cell
is what rip4rd did over the wire, timed from the script's first act.

| Script | It | We expect | rip4rd |
| --- | --- | --- | --- |
| `silent` | stops sending | its routes time out after 180 s, are sent with metric 16, and go 120 s later (2453 3.8) | metric 16 and out of the kernel after 15.1 s, gone 10.0 s later (timeout 15 s, garbage 10 s) |
| `poison` | sends every route with metric 16, again and again | each route it gave us starts deletion at once and leaves the kernel; the repeats leave the deadline as it is (2453 3.8, 3.9.2) | metric 16 and out of the kernel after 0.2 s, gone 10.0 s later, with poison every 2 s (garbage 10 s) |
| `no_split_horizon` | sends our routes back to us, with a real metric | when our route fails and our poison is lost, we adopt its advertisement; our poisoned reverse breaks the loop at once, simple split horizon only at its timeout, and with split horizon off on our side too the two count to infinity (2453 3.4.2, 3.4.3) | after t withdrew it and it went to metric 16: s's route back never taken in 10 s (our split horizon: poisoned reverse) |
| `flap` | withdraws and gives back a route every few seconds | triggered updates held to one per 1 to 5 s (2453 3.10.1) | 6 changes in 15 s, 4 seen by rip4rd; triggered updates: 3 sent, 1 left to the regular update |
| `equal_metric` | sends a route at the metric we already have, while our next hop goes quiet | we switch once our route is halfway to its timeout (2453 3.9.2) | kept s's route while s talked; took t's 8.6 s after s went quiet, without metric 16 first (timeout 15 s) |
| `storm` | sends a full update every 100 ms | our routes stay as they are, and the inputs are counted (2453 3.9) | 37 messages in 3 s counted; 10.16.0.0/16 kept at metric 2 via 10.0.12.2 throughout |
