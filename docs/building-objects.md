# Building objects

rip4r builds every RIP message, entry and authentication entry the same
way, as bgp4r, bfd4r and ldp4r do. This guide is run by
`test/unit/docs/building_objects_test.rb`: every example below runs, in
order, and each `# =>` is checked.

```ruby
require 'rip4r'
```

## Four ways in

Each class is built from field values, a Hash, its wire octets, or
another instance. All four give the same object, and `encode` is the
measure.

```ruby
a = RIP::Entry::V2.new(prefix: '10.1.0.0/16', metric: 2)
b = RIP::Entry::V2.new({ prefix: '10.1.0.0/16', metric: 2 })
c = RIP::Entry::V2.new(a.encode)
d = RIP::Entry::V2.new(a)
[a == b, a == c, a == d]   # => [true, true, true]
a.to_shex                  # => '000200000a010000ffff00000000000000000002'
a.to_hash                  # => { prefix: '10.1.0.0/16', metric: 2 }
```

A String is always wire octets. A field that is a String goes in a
Hash. A constructor reads its String and leaves it as it was.

`to_s` is tcpdump 4.99's form, where tcpdump has one:

```ruby
a.to_s   # => 'AFI IPv4,        10.1.0.0/16, tag 0x0000, metric: 2, next-hop: self'
```

## Nothing is validated

Building and encoding never check. Any command, version, AFI, metric,
mask or prefix length goes on the wire, so a router can be watched
handling it. Only what cannot be represented is refused: a value too
wide for its field.

```ruby
bad = RIP::Message.new(command: :response, version: 0, entries: [{ metric: 17 }])
bad.to_shex   # => '0200000000020000000000000000000000000000' + '00000011'
odd = RIP::Entry::V2.new(address: '10.1.0.0', mask: '255.0.255.0', metric: 2)
odd.prefix    # => '10.1.0.0/255.0.255.0'
wide = (RIP::Entry::V2.new(metric: 2**32) rescue $!)
wide.message  # => 'metric 4294967296 does not fit (0 to 4294967295)'
```

What a receiver makes of a message is `RIP::Validation`'s, below.

## Messages

A message is a header and route entries of 20 octets (RFC 2453 3.6).
The version picks the kind of entry: `V1` in versions 0 and 1, `V2` in
2 and later. A Hash entry is built as that kind.

```ruby
m = RIP::Message.new(command: :response, version: 2,
                     entries: [{ prefix: '10.1.0.0/16', metric: 2, tag: 7, next_hop: '10.0.0.3' }])
m.to_s             # => 'RIPv2, Response, length: 24'
m.entries[0].class # => RIP::Entry::V2
v1 = RIP::Message.new(command: :response, version: 1, entries: [{ address: '10.1.0.0', metric: 2 }])
v1.entries[0].to_s # => '10.1.0.0, metric: 2'
RIP::Message.new(v1.encode) == v1   # => true
```

A request for the whole table is one entry with the AFI 0 and the
metric 16 (3.9.1):

```ruby
q = RIP::Message.new(command: :request, entries: [{ afi: 0, metric: 16 }])
q.whole_table?   # => true
q.to_shex        # => '0102000000000000000000000000000000000000' + '00000010'
```

A command other than 1 and 2 is kept as its number, and octets after
the last whole entry as `extra`:

```ruby
u = RIP::Message.new(command: 9, entries: [], extra: "\x01\x02".b)
RIP::Message.new(u.encode).to_hash   # => { command: 9, version: 2, entries: [], extra: "\x01\x02".b }
```

An entry or an authentication entry read alone keeps the octets past
its 20 as `extra` too, and writes them back. A message hands each entry
its 20 octets only:

```ruby
e = RIP::Entry::V2.new(RIP::Entry::V2.new(prefix: '10.0.0.0/8', metric: 1).encode + "\xab\xcd".b)
e.to_hash        # => { prefix: '10.0.0.0/8', metric: 1, extra: "\xab\xcd".b }
e.encode.bytesize   # => 22
```

## Authentication

In version 2 and later, a first entry with the AFI 0xFFFF is the
authentication (RFC 2453 4.1), kept apart from the entries as `auth`.

```ruby
pw = RIP::Message.new(command: :response, auth: { type: :password, password: 'secret' },
                      entries: [{ prefix: '10.1.1.0/24', metric: 1 }])
pw.auth.to_s           # => 'Simple Text Authentication data: secret'
pw.entries.size        # => 1
pw.encode.bytesize     # => 44
```

Type 3 (RFC 4822 2.1) holds the Packet Length, worked out from the
entries unless given, the Key ID, the Authentication Data Length, the
sequence number, and a trailer after the entries with the digest. The
digest is octets, right or wrong on purpose: the codec computes none.

```ruby
md5 = RIP::Message.new(command: :response,
                       auth: { type: :crypto, key_id: 1, sequence: 5, digest: "\x11".b * 16 },
                       entries: [{ prefix: '10.1.1.0/24', metric: 1 }])
octets = md5.encode
octets.bytesize                       # => 64
octets.byteslice(8, 2).unpack1('n')   # => 44
RIP::Codec.hex(octets.byteslice(44, 4))   # => 'ffff0001'
RIP::Message.new(octets).auth.to_s    # => 'Auth header: Packet Len 24, Key-ID 1, Auth Data Len 16, SeqNo 5, MBZ 0, MBZ 0'
```

`to_s` prints the Packet Length the entry carries alone, 24; in the
message it is 44. A length given on purpose is kept, and so is the
Authentication Data Length:

```ruby
frr = RIP::Auth.new(type: :crypto, key_id: 1, digest: "\x11".b * 16, auth_data_length: 20)
frr.auth_data_length   # => 20
frr.digest.bytesize    # => 16
```

A security association computes it (RFC 4822 2.2): a Key ID, an
algorithm, keyed MD5 or HMAC-SHA1, -256, -384 or -512, and a key that
is never shown. It signs a message with a sequence number, and
verifies the octets of one:

```ruby
sa = RIP::SecurityAssociation.new(key_id: 1, algorithm: :md5, key: 'secret')
signed = sa.sign(md5, sequence: 6)
RIP::Message.new(signed).auth.sequence   # => 6
sa.verify(signed)                        # => true
signed.include?('secret')                # => false
sha = RIP::SecurityAssociation.new(key_id: 2, algorithm: :sha256, key: 'k')
sha.sign(md5, sequence: 1).bytesize      # => 80
sha.verify(signed)                       # => false
sa.inspect                               # => '#<RIP::SecurityAssociation key_id=1 md5>'
```

The key is not in the message: a keyed MD5 digest is computed with
the key in the Authentication Data's place (2.4), an HMAC with Apad
there (2.5). A `RIP::KeyChain` holds an interface's associations, each
with its send and accept lifetimes, and chooses one to send with and
the one a Key ID names on receipt, never another (3.2).

The type picks the class through a registry, as isis's TLVs do. A
type nobody registered is `Unknown`, kept with its octets and written
back as it came:

```ruby
RIP::Auth.class_for(3)          # => RIP::Auth::Crypto
RIP::Auth.class_for(:password)  # => RIP::Auth::Password
odd = RIP::Auth.new(type: 9, value: 'x'.b * 16)
odd.class                       # => RIP::Auth::Unknown
RIP::Auth.new(odd.encode) == odd   # => true
```

## RIPng

`RIP::Message::Ng` is RIPng's message (RFC 2080 2.1), on port 521. Its
entries are routes, `Ng`, and next hops, `NgNextHop`, whose metric is
0xFF (2.1.1).

```ruby
ng = RIP::Message::Ng.new(command: :response,
                          entries: [{ next_hop: 'fe80::1' }, { prefix: '2001:db8::/48', metric: 1 }])
ng.entries.map(&:class)   # => [RIP::Entry::NgNextHop, RIP::Entry::Ng]
ng.to_s                   # => 'ripng-resp 2: next hop fe80::1 2001:db8::/48 (1)'
RIP::Message::Ng.new(command: :request, entries: [{ prefix: '::/0', metric: 16 }]).to_s   # => 'ripng-req dump'
```

## Validation

`RIP::Validation.check` takes a received message and what the router
knows, and answers findings. Each names its rule, its section and the
action the RFC asks for.

```ruby
got = RIP::Message.new(command: :response, version: 2,
                       entries: [{ prefix: '127.0.0.1/32', metric: 1 }, { prefix: '10.1.0.0/16', metric: 17 }])
found = RIP::Validation.check(got, port: 520, source: '10.0.0.2', connected: ['10.0.0.0/24'])
found.map { [_1.name, _1.action, _1.entry] }   # => [[:bad_destination, :ignore_entry, 0], [:bad_metric, :ignore_entry, 1]]
RIP::Validation.discard?(found)                # => false
```

A receive policy picks between the actions a rule allows (`:rfc`,
`:lenient`, `:strict`). Only `too_many_entries` may be escalated:

```ruby
many = RIP::Message.new(command: :response, entries: Array.new(26) { { prefix: "10.#{_1}.0.0/16" } })
f = RIP::Validation.check(many).first
[f.name, RIP::Validation.action(f, :rfc), RIP::Validation.action(f, :strict)]   # => [:too_many_entries, :record, :discard]
```

## The codec classes

Each has an entry in `test/unit/to_hash_catalog.rb`:

- `RIP::Message`
- `RIP::Message::Ng`
- `RIP::Entry::V1`
- `RIP::Entry::V2`
- `RIP::Entry::Ng`
- `RIP::Entry::NgNextHop`
- `RIP::Auth::Password`
- `RIP::Auth::Crypto`
- `RIP::Auth::Unknown`
