#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
#
# This file is part of RIP4R.
#
# RIP4R is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# RIP4R is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with RIP4R.  If not, see <http://www.gnu.org/licenses/>.
#++

require 'rip/message'
require 'rip/validation'
require 'rip/security_association'

module RIP
  # The catalog of crafted messages, as bgp4r's BGP::Fault and ldp4r's
  # LDP::Fault (routescope docs/design/protocol-conventions.md, part 3;
  # docs/design/rip.md, "RIP::Fault and RIP::Behaviour"). The injector
  # sends each one to a receiver and checks what it did against what
  # the RFC expects.
  #
  # Each entry is a message from a peer to a receiver on one network,
  # and what the receiver knows of it: the port it came from, its
  # source, the interface's switches. All but the one wrong thing is
  # what a correct peer sends, so each entry makes one Validation
  # finding, the one it is named for.
  #
  #   Fault.build(:bad_metric)                      # => Message
  #   Fault.wire(:bad_metric)                       # => octets
  #   Fault.context(:bad_metric)                    # => what Validation is told
  #   Fault.build(:bad_metric, peer: '10.0.12.2', receiver: '10.0.12.1/24')
  module Fault
    PEER = '10.0.12.2'
    RECEIVER = '10.0.12.1/24'
    # RIPng's entries come from a link-local peer.
    NG_PEER = 'fe80::2'
    # A route a correct peer sends, beside the one that is wrong, so a
    # receiver that ignores one entry is seen to keep the other.
    ROUTE = '10.1.0.0/16'
    NG_ROUTE = '2001:db8:1::/48'
    # The security association peer and receiver share for the keyed
    # entries, Key ID 1. An entry whose message carries it is signed with
    # it on the wire, so its digest is right and only the one wrong
    # thing is wrong: seq_decreasing reaches its sequence number, past
    # the digest a receiver checks first (RFC 4822 2.3.2).
    KEY = { key_id: 1, algorithm: :md5, key: 'secret' }.freeze
    # The route of what the peer sends before an entry that needs a
    # history, kept apart from ROUTE.
    BEFORE_ROUTE = '10.2.0.0/16'

    # Each entry: [name, description, the RFC section, a block (peer,
    # receiver) that builds the message], then options, each a key of
    # Validation.check that the entry sets for the receiver:
    #   port, source, receive, auth, password, key_ids, verify,
    #   last_sequence, hop_limit, multicast
    # The name is the Validation finding, and its action is what the RFC
    # expects: :discard, :ignore_entry, :use_sender, :accept, or :record
    # where the RFC does not say what a receiver does, so the fault
    # matrix records what each one does.
    CATALOG = [
      [:version_zero, 'a response of version 0', '2453 5, 1058 3.4',
       ->(_p, _r) { Fault.v1(version: 0) }],
      [:v1_mbz_nonzero, 'a version 1 response with its header\'s must be zero field set', '2453 5, 1058 3.4',
       ->(_p, _r) { Fault.v1(must_be_zero: 1) }],
      [:mbz_nonzero, 'a version 2 response with its header\'s must be zero field set', '2453 5',
       ->(_p, _r) { Fault.v2(must_be_zero: 1) }],
      [:version_refused, 'a version 2 response, to an interface that receives version 1 only', '2453 5.1',
       ->(_p, _r) { Fault.v2 }, { receive: :rip1 }],
      [:unknown_command, 'a version 2 message of command 9', '2453 3.6',
       ->(_p, _r) { Fault.v2(command: 9) }],
      [:too_many_entries, 'a response of 26 entries, one more than 25', '2453 3.6, 4.1',
       ->(_p, _r) { Fault.v2(entries: (0..25).map { { prefix: "10.2.#{_1}.0/24", metric: 1 } }) }],
      [:auth_unexpected, 'a password, to an interface with no authentication', '2453 5.2',
       ->(_p, _r) { Fault.v2(auth: { type: :password, password: 'secret' }) }],
      [:auth_missing, 'no authentication, to an interface with a password', '2453 5.2',
       ->(_p, _r) { Fault.v2 }, { auth: :password, password: 'secret' }],
      [:auth_failed, 'the password "wrong", to an interface whose password is "secret"', '2453 5.2, 4822 2.3.2',
       ->(_p, _r) { Fault.v2(auth: { type: :password, password: 'wrong' }) }, { auth: :password, password: 'secret' }],
      [:key_id_unknown, 'a keyed digest of Key ID 2, to an interface with Key ID 1 only', '4822 2.3.2',
       ->(_p, _r) { Fault.v2(auth: Fault.crypto(key_id: 2)) }, { auth: :crypto, key_ids: [1] }],
      [:seq_decreasing, 'sequence number 5 after 10, Key ID 1', '4822 2.3.2',
       ->(_p, _r) { Fault.v2(auth: Fault.crypto(sequence: 5)) },
       { auth: :crypto, key_ids: [1], verify: ->(_m) { true }, last_sequence: { 1 => 10 } }],
      [:not_from_rip_port, 'a response from port 1520', '2453 3.9.2',
       ->(_p, _r) { Fault.v2 }, { port: 1520 }],
      [:source_not_connected, 'a response from 10.9.9.2, off the receiving interface\'s network', '2453 3.9.2',
       ->(_p, _r) { Fault.v2 }, { source: '10.9.9.2' }],
      [:source_is_own, 'a response from the receiver\'s own address', '2453 3.9.2',
       ->(_p, _r) { Fault.v2 }, { source: :receiver }],
      [:source_not_link_local, 'a RIPng response from 2001:db8::2, not a link-local address', '2080 2.4.2',
       ->(_p, _r) { Fault.ng }, { source: '2001:db8::2' }],
      [:hop_limit_not_255, 'a RIPng update multicast with hop limit 64', '2080 2.4.2',
       ->(_p, _r) { Fault.ng }, { hop_limit: 64 }],
      [:unknown_afi, 'an entry of address family 3, before a correct one', '2453 3.6, 5.2',
       ->(_p, _r) { Fault.v2(entries: [{ afi: 3, address: '10.3.0.0', mask: '255.255.0.0', metric: 1 }, Fault.route]) }],
      [:bad_destination, 'an entry for 127.0.0.0/8, before a correct one', '2453 3.9.2',
       ->(_p, _r) { Fault.v2(entries: [{ prefix: '127.0.0.0/8', metric: 1 }, Fault.route]) }],
      [:bad_prefix_length, 'a RIPng entry of prefix length 129, before a correct one', '2080 2.4.2',
       ->(_p, _r) { Fault.ng(entries: [{ prefix: '2001:db8:3::/129', metric: 1 }, Fault.ng_route]) }],
      [:bad_metric, 'an entry of metric 17, before a correct one', '2453 3.9.2',
       ->(_p, _r) { Fault.v2(entries: [{ prefix: '10.3.0.0/16', metric: 17 }, Fault.route]) }],
      [:next_hop_not_connected, 'an entry whose Next Hop 10.9.9.9 is off the network', '2453 4.4',
       ->(_p, _r) { Fault.v2(entries: [Fault.route(next_hop: '10.9.9.9')]) }],
      [:next_hop_not_link_local, 'a RIPng next hop entry of 2001:db8::9, not link-local', '2080 2.1.1',
       ->(_p, _r) { Fault.ng(entries: [{ next_hop: '2001:db8::9' }, Fault.ng_route]) }]
    ].freeze

    # What a receiver is told when an entry does not say: a response from
    # the peer's RIP port, on the network they share, with no
    # authentication.
    RIP_CONTEXT = { port: Message::PORT, receive: :both, auth: nil }.freeze
    # RIPng's updates are multicast with hop limit 255 (2080 2.4.2).
    NG_CONTEXT = { port: Message::Ng::PORT, hop_limit: 255, multicast: true }.freeze

    module_function

    def v1(**fields)
      Message.new({ command: :response, version: 1, entries: [{ address: '10.1.0.0', metric: 1 }] }.merge(fields))
    end

    def v2(**fields)
      Message.new({ command: :response, version: 2, entries: [route] }.merge(fields))
    end

    def ng(**fields)
      Message::Ng.new({ command: :response, entries: [ng_route] }.merge(fields))
    end

    def route(**fields)
      { prefix: ROUTE, metric: 1 }.merge(fields)
    end

    def ng_route
      { prefix: NG_ROUTE, metric: 1 }
    end

    # A keyed digest's entry. Its digest is not checked here: the
    # receiver's verify is.
    def crypto(key_id: 1, sequence: 20)
      { type: :crypto, key_id: key_id, sequence: sequence, digest: "\x00".b * 16 }
    end

    def names
      CATALOG.map(&:first)
    end

    # The entries, as Hashes.
    def catalog
      CATALOG.map do |name, desc, rfc, build, opts|
        action, = Validation::RULES.fetch(name)
        { name: name, finding: name, description: desc, action: action, rfc: "RFC #{rfc}", build: build,
          ripng: rfc.start_with?('2080'), context: opts || {} }
      end
    end

    def entry(name)
      catalog.find { |e| e[:name] == name } or raise ArgumentError, "unknown fault #{name.inspect}, see Fault::CATALOG"
    end

    # The message an entry names, from peer to receiver.
    def build(name, peer: PEER, receiver: RECEIVER)
      entry(name)[:build].call(peer, receiver)
    end

    # The octets: signed with KEY when the message carries its Key ID.
    def wire(name, **where)
      m = build(name, **where)
      a = m.is_a?(Message) && m.auth
      return m.encode unless a.is_a?(Auth::Crypto) && a.key_id == KEY[:key_id]

      SecurityAssociation.new(**KEY).sign(m, sequence: a.sequence)
    end

    # What the peer sends before an entry, so the receiver has heard what
    # the entry's context says it has: a message signed with KEY at each
    # last sequence number, carrying BEFORE_ROUTE. Octets, in order.
    def before(name)
      (entry(name)[:context][:last_sequence] || {}).map do |key_id, sequence|
        m = Message.new(command: :response, entries: [{ prefix: BEFORE_ROUTE, metric: 1 }])
        SecurityAssociation.new(**KEY, key_id: key_id).sign(m, sequence: sequence)
      end
    end

    # The receiver's keys, as a file gives them, for an entry whose
    # receiver has keys: KEY.
    def keys(name)
      return nil unless entry(name)[:context][:auth] == :crypto

      { KEY[:key_id].to_s => { 'algorithm' => KEY[:algorithm].to_s, 'key' => KEY[:key] } }
    end

    # What Validation is told about the receiver of an entry, as
    # Validation.check's keywords: the entry's own, over the defaults.
    def context(name, peer: PEER, receiver: RECEIVER)
      e = entry(name)
      address = receiver.split('/').first
      base = if e[:ripng]
               NG_CONTEXT.merge(source: NG_PEER, own: [])
             else
               RIP_CONTEXT.merge(source: peer, connected: [network(receiver)], own: [address])
             end
      ctx = base.merge(e[:context])
      ctx[:source] = address if ctx[:source] == :receiver
      ctx
    end

    def network(cidr)
      address, len = cidr.split('/')
      "#{IPAddr.new(address).mask(Integer(len))}/#{len}"
    end

    # Crafting helpers, for cases outside the catalog (bgp4r's
    # bgp/fault.rb). Each takes and gives octets.

    # The first n octets.
    def truncate(octets, n)
      octets.byteslice(0, n)
    end

    # n octets of fill after.
    def pad(octets, n, fill = "\x00".b)
      octets + (fill * n)
    end

    # The command set to value (2453 3.6).
    def command(octets, value)
      [Codec.int('command', value, Codec::U8)].pack('C') + octets.byteslice(1..)
    end

    # The version set to value (2453 3.6).
    def version(octets, value)
      octets.byteslice(0, 1) + [Codec.int('version', value, Codec::U8)].pack('C') + octets.byteslice(2..)
    end

    # The first route entry twice. The message is built again, so a
    # keyed digest's Packet Length is worked out for the new size, and
    # raises when it does not fit.
    def duplicate(octets)
      m = Message.new(octets)
      first = m.entries.first or raise ArgumentError, 'no entry to duplicate'
      h = m.to_hash
      h[:entries] = [first.to_hash] + h[:entries]
      m.class.new(h).encode
    end
  end
end
