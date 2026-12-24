# rip4r-sim

`rip4r-sim` sends RIP that a test chooses: one crafted message, a fault
from the catalog, or a neighbor that advertises the routes it is given
and misbehaves on a script. The design is routescope's
`docs/design/rip.md`, "The injector, rip4r-sim". `test/unit/docs/sim_test.rb`
holds the paths, their body keys, the behaviours and the event kinds
below to the code.

```sh
rip4r-sim -f sim.yml                  # the API on 127.0.0.1:8080
rip4r-sim -f sim.yml --api 9000 -d    # another port; log at debug
```

It needs root, as `rip4rd` does: port 520, and a raw socket for a forged
source.

## The file

YAML. Unknown keys are refused by name, and so are `rip4rd`'s: the
sim's neighbor comes from `POST /api/neighbor`, not a file.

```yaml
interface: eth1          # the interface it sends on, required
address: 10.0.12.2/24    # its address there, with its length, required
api: 127.0.0.1:8080      # its HTTP API, the loopback by default
```

## Port 520 and the sources

Its neighbor sends and receives as `rip4rd` does: one socket on the
interface, port 520, joined to 224.0.0.9. It binds the port only while a
neighbor runs, so it can share a namespace with a `rip4rd` on other
interfaces.

A crafted message goes out from a socket of its own, opened for that
message, from any source port and with any TTL. One whose source is not
the sim's own address goes out through a raw socket, with IP and UDP
headers built by `rip4r-sim`. Measured on Linux 7.0 between two
namespaces:

- A forged source off the link reaches the receiver, by multicast and by
  unicast, only when the receiver's reverse-path filter is off:
  `net.ipv4.conf.all.rp_filter` and the interface's both 0. On, strict
  (1) or loose (2), the receiver's kernel drops it. Ubuntu turns it on.
- A source that is the receiver's own address never arrives: the
  receiver's kernel drops it before any socket sees it. So the
  `source_is_own` fault cannot be shown over the wire.

## The HTTP API

As `bfd4r-sim`: GET for reads, POST for actions, JSON bodies. A POST
carries `X-RIP4R: routescope`; without it, 403. A request the caller can
fix answers 400, a state that refuses it now 409, both with
`{"error": "..."}`. `GET /api` lists the paths.

| Path | Does |
| --- | --- |
| `POST /api/send` | one message: `command`, `version`, `must_be_zero`, `entries`, and `auth` or `sign`, or raw `octets` in hex; to `to` (224.0.0.9) and `port`, from `source` and `source_port`, with `ttl` |
| `POST /api/fault` | one catalog entry (`case`), to `to` (224.0.0.9), from the port and source the entry says; answers its finding, what the RFC expects, the section, what the receiver must be set to (`receiver`), and for a keyed entry the receiver's `keys` |
| `POST /api/neighbor` | a well behaved neighbor on the interface, advertising `routes`, with its `timers` and the interface's `cost`, `send`, `receive`, `split_horizon`, and `password` or `keys`; with `behaviour`, on that script from the start |
| `POST /api/behave` | switch the running neighbor to a script (`name`, `after`, `period`, `prefix`, `metric`) |
| `POST /api/routes` | `add` routes to what the neighbor advertises, or change their metric and tag, and `withdraw` prefixes |
| `POST /api/stop` | end the script and the neighbor; with `script` true, the script only |
| `GET /api/info` | the version, the API number, every path as `GET /api/status` or `POST /api/fault`, the event kinds and the last event's number: `rip4rd`'s `api.info`, in its shape |
| `GET /api/status` | the version, the interface and address, and the neighbor: its script, what it advertises, its table, each route with its `timer` and the seconds left (`expires_in`) as `rip4rd`'s `show.routes`, and its counters |
| `GET /api/sent` | messages sent: by `send`, by fault, and by the neighbor |
| `GET /api/received` | messages received on the neighbor's socket, those that did not decode, the last 100 |
| `GET /api/catalog` | the actions, the fault catalog and the behaviours |
| `GET /api/events` | the events after `since=N` |

A route is `"10.5.0.0/16"`, or an object with `prefix`, `metric` (1 to
15, 1 by default) and `tag`. The RIPng faults are refused until RIPng,
`rip.md`'s step 9; `catalog` marks them `"sent": false`.

```sh
H='X-RIP4R: routescope'
curl -s -H "$H" -d '{"routes":[{"prefix":"10.5.0.0/16","metric":2}]}' 127.0.0.1:8080/api/neighbor
curl -s -H "$H" -d '{"case":"source_not_connected"}' 127.0.0.1:8080/api/fault
curl -s -H "$H" -d '{"name":"poison","after":0}' 127.0.0.1:8080/api/behave
curl -s 127.0.0.1:8080/api/status
```

### Keyed digests

The neighbor's `keys` are `rip4rd`'s, a mapping of Key IDs (RFC 4822):

```json
{
  "routes": ["10.5.0.0/16"],
  "keys": {
    "1": { "algorithm": "md5", "key": "secret", "send_until": "2026-12-31T00:00:00Z" },
    "2": { "algorithm": "sha256", "key": "newer", "send_from": "2026-12-30T00:00:00Z" }
  }
}
```

It signs what it sends with them, and checks what it hears, as
`rip4rd` does; `status` shows their Key IDs and algorithms, never a
key. A `poison` script signs its poisoned message again, since the
digest covers the metrics.

`send` with `sign` signs a message made from its fields: an object of
`key_id` (1 by default), `algorithm`, `key` and `sequence` (0 by
default). With a wrong key it is a digest the receiver must refuse:

```json
{
  "to": "10.0.12.1",
  "entries": [{ "prefix": "10.6.0.0/16", "metric": 1 }],
  "sign": { "key_id": 1, "algorithm": "md5", "key": "secret", "sequence": 3 }
}
```

The catalog's keyed entries are signed with its own test key,
`RIP::Fault::KEY`: keyed MD5, Key ID 1, `secret`, which `fault`'s answer
gives as `keys` for the receiver. `seq_decreasing` is sent after a
message signed at sequence 10, carrying 10.2.0.0/16, so the receiver
has a last sequence number to fall below; `sent` counts both.

## The behaviours

A script counts its time from its start: the neighbor's, or the switch.
`no_split_horizon` changes the interface, so start it with
`POST /api/neighbor` and `behaviour`. A neighbor stopped sends nothing
more, so its routes time out at the receiver.

| Name | What the neighbor does |
| --- | --- |
| `silent` | stops sending |
| `poison` | sends every route with metric 16, again and again |
| `no_split_horizon` | sends our routes back to us, with a real metric |
| `flap` | withdraws and gives back a route every few seconds |
| `equal_metric` | sends a route at the metric we already have |
| `storm` | sends a full update every 100 ms |

What RFC 2453 expects of the receiver in each case is in
`RIP::Behaviour::SCRIPTS` and `GET /api/catalog`.

## Events

In `rip4rd`'s shape: `send`, `fault`, `neighbor`, `behave`, `routes`,
`stop`, and from the neighbor's Router, `route` (a route of its table
added, changed, down with its `reason`, or gone), `finding` (what it found in what it
heard) and `security` (no key to send with yet, or the last used past
its lifetime); `overflow` when a reader falls behind.
