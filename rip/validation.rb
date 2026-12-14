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

require 'ipaddr'
require 'rip/message'

module RIP
  # Every receive rule, in one place (routescope
  # docs/design/protocol-conventions.md, part 2, and amendment 2; the
  # table of docs/design/rip.md, "RIP::Validation").
  #
  # It runs only on what was received. Building and encoding are never
  # checked. A finding names what the sender got wrong, the section, and
  # the action the RFC asks of the receiver:
  #
  #   :discard       act on nothing in the message
  #   :ignore_entry  act as if the entry were not there, go on with the
  #                  next (RFC 2453 3.9.2, RFC 2080 2.4.2)
  #   :use_sender    treat the next hop as the sender: 0.0.0.0, or ::
  #                  (RFC 2453 4.4, RFC 2080 2.1.1)
  #   :accept        go on as if the field were right (RFC 2453 5)
  #   :record        count and log it; the RFC fixes no action
  #
  # Most rules need what only the router knows. Each is checked only
  # when the caller gives it:
  #
  #   port:        the UDP source port
  #   source:      the IP source address, "10.0.0.2" or "fe80::2"
  #   connected:   the networks of the ingress interface, prefixes such
  #                as "10.0.0.0/24", for the source and the next hops
  #   own:         the router's own addresses
  #   receive:     the interface's receive switch (RFC 2453 5.1): :rip1,
  #                :rip2, :both or :none
  #   auth:        the interface's authentication, checked only when
  #                given: nil for none,
  #                :password or :crypto (RFC 2453 5.2)
  #   password:    the password, for :password
  #   key_ids:     the Key IDs with a security association on the
  #                interface, for :crypto (RFC 4822 2.3.2 (2))
  #   verify:      a callable that takes the message and answers whether
  #                its digest is right, for :crypto (2.3.2 (3) to (5));
  #                the digests are the router's, not the codec's
  #   last_sequence: the last sequence number from this sender, by Key
  #                ID: anything with [], a Hash or a Proc (2.3.2 (6))
  #   lost:        true when the sender's routes have expired, so its
  #                connectivity was lost (2.3.2 (6))
  #   hop_limit:   the IPv6 hop limit, and
  #   multicast:   true when the destination was multicast, for RIPng's
  #                check on updates (RFC 2080 2.4.2)
  module Validation
    Finding = Struct.new(:name, :action, :reason, :entry, :escalate) do
      def to_s
        "#{name}: #{reason} (#{action}#{" entry #{entry}" if entry})"
      end
    end

    # name => [action, section, escalate]. escalate is what :strict may
    # do instead, only where the RFC fixes no action.
    RULES = {
      version_zero: [:discard, 'RFC 2453 5, RFC 1058 3.4'],
      v1_mbz_nonzero: [:discard, 'RFC 2453 5, RFC 1058 3.4'],
      mbz_nonzero: [:accept, 'RFC 2453 5, RFC 1058 3.4'],
      version_refused: [:discard, 'RFC 2453 5.1'],
      unknown_command: [:record, 'RFC 2453 3.6, RFC 2080 2.4'],
      too_many_entries: [:record, 'RFC 2453 3.6, 4.1', :discard],
      auth_unexpected: [:discard, 'RFC 2453 5.2'],
      auth_missing: [:discard, 'RFC 2453 5.2'],
      auth_failed: [:discard, 'RFC 2453 5.2, RFC 4822 2.3.2'],
      key_id_unknown: [:discard, 'RFC 4822 2.3.2'],
      seq_decreasing: [:discard, 'RFC 4822 2.3.2'],
      not_from_rip_port: [:discard, 'RFC 2453 3.9.2, RFC 2080 2.4.2'],
      source_not_connected: [:discard, 'RFC 2453 3.9.2'],
      source_not_link_local: [:discard, 'RFC 2080 2.4.2'],
      source_is_own: [:discard, 'RFC 2453 3.9.2, RFC 2080 2.4.2'],
      hop_limit_not_255: [:discard, 'RFC 2080 2.4.2'],
      unknown_afi: [:ignore_entry, 'RFC 2453 3.6, 5.2'],
      bad_destination: [:ignore_entry, 'RFC 2453 3.9.2, RFC 2080 2.4.2'],
      bad_prefix_length: [:ignore_entry, 'RFC 2080 2.4.2'],
      bad_metric: [:ignore_entry, 'RFC 2453 3.9.2, RFC 2080 2.4.2'],
      next_hop_not_connected: [:use_sender, 'RFC 2453 4.4'],
      next_hop_not_link_local: [:use_sender, 'RFC 2080 2.1.1']
    }.freeze

    # The receive policies (amendment 2):
    #   :rfc      each finding's action
    #   :lenient  the same effect on the router as :rfc; the caller logs
    #             and keeps every finding
    #   :strict   a finding the RFC leaves open escalates to its escalate
    #             action; every other as :rfc
    POLICIES = %i[rfc strict lenient].freeze

    LOOPBACK = IPAddr.new('127.0.0.0/8')
    NET_ZERO = IPAddr.new('0.0.0.0/8')
    NOT_UNICAST = IPAddr.new('224.0.0.0/3')
    V6_MULTICAST = IPAddr.new('ff00::/8')
    V6_LINK_LOCAL = IPAddr.new('fe80::/10')

    module_function

    def finding(name, why, entry: nil)
      action, section, escalate = RULES.fetch(name)
      Finding.new(name, action, "#{why} (#{section})", entry, escalate)
    end

    # What a finding does under a policy.
    def action(finding, policy = :rfc)
      raise ArgumentError, "unknown policy #{policy.inspect}" unless POLICIES.include?(policy)

      policy == :strict && finding.escalate ? finding.escalate : finding.action
    end

    # True when a finding drops the whole message under the policy.
    def discard?(findings, policy = :rfc)
      findings.any? { action(_1, policy) == :discard }
    end

    # The findings for a received message.
    def check(message, port: nil, source: nil, connected: nil, own: nil, receive: :both, auth: :unknown,
              password: nil, key_ids: nil, verify: nil, last_sequence: nil, lost: false, hop_limit: nil,
              multicast: false)
      ctx = { port: port, source: source, connected: nets(connected), own: Array(own).map(&:to_s),
              receive: receive, auth: auth, password: password, key_ids: key_ids, verify: verify,
              last_sequence: last_sequence, lost: lost, hop_limit: hop_limit, multicast: multicast }
      found = []
      if message.is_a?(Message::Ng)
        check_ng(message, ctx, found)
      else
        check_rip(message, ctx, found)
      end
      found
    end

    # RIP-1 and RIP-2.
    def check_rip(message, ctx, found)
      header(message, found)
      found << finding(:unknown_command, "command #{message.command}") unless message.request? || message.response?
      count = message.entries.size + (message.auth ? 1 : 0)
      found << finding(:too_many_entries, "#{count} entries, more than #{Message::MAX_ENTRIES}") if count > Message::MAX_ENTRIES
      receive_switch(message, ctx, found)
      authentication(message, ctx, found) unless ctx[:auth] == :unknown
      return unless message.response?

      source(message, ctx, Message::PORT, found)
      message.entries.each_with_index { rip_entry(_1, _2, ctx, found) }
    end

    # RIPng (RFC 2080). It names no version rule; its "must be zero"
    # fields are ignored on receipt (2.1.1).
    def check_ng(message, ctx, found)
      found << finding(:mbz_nonzero, "header must be zero is #{message.must_be_zero}") unless message.must_be_zero.zero?
      found << finding(:unknown_command, "command #{message.command}") unless message.request? || message.response?
      return unless message.response?

      source(message, ctx, Message::Ng::PORT, found)
      if ctx[:source] && !V6_LINK_LOCAL.include?(IPAddr.new(ctx[:source]))
        found << finding(:source_not_link_local, "source #{ctx[:source]}")
      end
      # Only updates, multicast from the RIPng port; a response to a query
      # may cross routers.
      if ctx[:hop_limit] && ctx[:multicast] && ctx[:port] == Message::Ng::PORT && ctx[:hop_limit] != 255
        found << finding(:hop_limit_not_255, "hop limit #{ctx[:hop_limit]}")
      end
      message.entries.each_with_index { ng_entry(_1, _2, found) }
    end

    # The version rules of RFC 1058 3.4, restated by RFC 2453 5.
    def header(message, found)
      if message.version.zero?
        found << finding(:version_zero, 'version 0')
      elsif message.version == 1
        mbz = message.must_be_zero.positive? || message.entries.any? { _1.must_be_zero.any?(&:positive?) }
        found << finding(:v1_mbz_nonzero, 'a must be zero field is set in version 1') if mbz
      else
        set = message.must_be_zero.positive? || (message.auth.is_a?(Auth::Crypto) && message.auth.reserved.any?(&:positive?))
        found << finding(:mbz_nonzero, "a must be zero field is set in version #{message.version}") if set
      end
    end

    def receive_switch(message, ctx, found)
      v = message.version
      refused = case ctx[:receive]
                when :none then true
                when :rip1 then v != 1
                when :rip2 then v < 2
                else false
                end
      found << finding(:version_refused, "version #{v}, receive #{ctx[:receive]}") if refused && v.positive?
    end

    # RFC 2453 5.2 and RFC 4822 2.3.2. A version 1 message under
    # authentication "should be ignored": it is auth_missing.
    def authentication(message, ctx, found)
      return if message.version.zero?

      a = message.auth
      if ctx[:auth].nil?
        found << finding(:auth_unexpected, "authentication type #{a.type}, none configured") if a
        return
      end
      return found << finding(:auth_missing, "no authentication, #{ctx[:auth]} configured") unless a

      case ctx[:auth]
      when :password then password(a, ctx, found)
      when :crypto then crypto(message, a, ctx, found)
      else raise ArgumentError, "unknown authentication #{ctx[:auth].inspect}"
      end
    end

    def password(auth, ctx, found)
      return found << finding(:auth_failed, "authentication type #{auth.type}, password configured") unless auth.is_a?(Auth::Password)
      return if ctx[:password].nil? || auth.password == Codec.binary(ctx[:password])

      found << finding(:auth_failed, 'the password differs')
    end

    def crypto(message, auth, ctx, found)
      return found << finding(:auth_failed, "authentication type #{auth.type}, crypto configured") unless auth.is_a?(Auth::Crypto)
      if ctx[:key_ids] && !ctx[:key_ids].include?(auth.key_id)
        return found << finding(:key_id_unknown, "Key ID #{auth.key_id}")
      end
      return found << finding(:auth_failed, "the digest of Key ID #{auth.key_id} differs") if ctx[:verify] && !ctx[:verify].call(message)

      last = ctx[:last_sequence] && ctx[:last_sequence][auth.key_id]
      return unless last && auth.sequence < last
      # Once connectivity was lost, zero is accepted, and anything above
      # the last; a lower number that is not zero is still refused.
      return if ctx[:lost] && auth.sequence.zero?

      found << finding(:seq_decreasing, "sequence #{auth.sequence} after #{last}, Key ID #{auth.key_id}")
    end

    # The checks of a response as a whole (RFC 2453 3.9.2, RFC 2080 2.4.2).
    def source(_message, ctx, rip_port, found)
      found << finding(:not_from_rip_port, "from port #{ctx[:port]}") if ctx[:port] && ctx[:port] != rip_port
      return unless ctx[:source]

      found << finding(:source_is_own, "from #{ctx[:source]}, an own address") if own?(ctx[:source], ctx)
      return if ctx[:connected].nil? || ctx[:source].include?(':')
      return if ctx[:connected].any? { _1.include?(IPAddr.new(ctx[:source])) }

      found << finding(:source_not_connected, "from #{ctx[:source]}")
    end

    def own?(address, ctx)
      a = IPAddr.new(address)
      ctx[:own].any? { IPAddr.new(_1) == a }
    end

    def rip_entry(entry, i, ctx, found)
      return found << finding(:unknown_afi, "AFI #{entry.afi}", entry: i) unless entry.afi == Entry::AFI_INET

      found << finding(:bad_destination, "destination #{entry.address}", entry: i) unless destination?(entry.address)
      found << finding(:bad_metric, "metric #{entry.metric}", entry: i) unless entry.metric.between?(1, 16)
      return unless entry.is_a?(Entry::V2) && entry.next_hop != '0.0.0.0' && ctx[:connected]
      return if ctx[:connected].any? { _1.include?(IPAddr.new(entry.next_hop)) }

      found << finding(:next_hop_not_connected, "next hop #{entry.next_hop}", entry: i)
    end

    # "unicast; not net 0 or 127" (RFC 2453 3.9.2). 0.0.0.0 itself is the
    # default route (3.7).
    def destination?(address)
      a = IPAddr.new(address)
      return true if address == '0.0.0.0'

      !(LOOPBACK.include?(a) || NET_ZERO.include?(a) || NOT_UNICAST.include?(a))
    end

    def ng_entry(entry, i, found)
      if entry.is_a?(Entry::NgNextHop)
        found << finding(:mbz_nonzero, 'a next hop entry has must be zero set', entry: i) if entry.must_be_zero.any?(&:positive?)
        nh = IPAddr.new(entry.next_hop)
        unless entry.next_hop == '::' || V6_LINK_LOCAL.include?(nh)
          found << finding(:next_hop_not_link_local, "next hop #{entry.next_hop}", entry: i)
        end
        return
      end
      a = IPAddr.new(entry.address)
      found << finding(:bad_destination, "destination #{entry.prefix}", entry: i) if V6_MULTICAST.include?(a) || V6_LINK_LOCAL.include?(a)
      found << finding(:bad_prefix_length, "prefix length #{entry.length}", entry: i) if entry.length > 128
      found << finding(:bad_metric, "metric #{entry.metric}", entry: i) unless entry.metric.between?(1, 16)
    end

    def nets(connected)
      connected && Array(connected).map { _1.is_a?(IPAddr) ? _1 : IPAddr.new(_1.to_s) }
    end
  end
end
