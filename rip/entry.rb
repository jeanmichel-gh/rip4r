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

require 'rip/codec'
require 'rip/capture/field'

module RIP
  # A route entry, 20 octets (RFC 2453 3.6, 4; RFC 2080 2.1). The kind is
  # chosen by the message that holds it, never by the entry alone: a
  # version 1 message holds V1 entries, a version 2 or later message V2
  # entries, a RIPng message Ng entries and next hops. So an unknown AFI
  # is kept in its message's kind, every octet as it came.
  #
  # Each kind is built four ways: from field values, a Hash, its 20
  # octets, or another instance. Nothing is validated; RIP::Validation
  # checks what was received.
  class Entry
    def initialize(arg = nil, **fields)
      case arg
      when nil then assign(take_extra(fields))
      when Hash then assign(take_extra(arg))
      when String then parse(Codec.binary(arg))
      when self.class then parse(arg.encode)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    # Octets past the 20, kept when an entry is read alone or built with
    # extra:, and written back (as ldp4r: an object read alone keeps
    # every octet it is given). A message hands each entry its 20 only.
    def extra
      @extra || String.new
    end

    def encode
      own_encode << extra
    end

    def to_hash
      h = own_hash
      h[:extra] = extra unless extra.empty?
      h
    end

    # The entry's fields for the packet pane, from off octets into the
    # frame (RIP::Capture).
    def to_capture(off = 0)
      o = encode
      kids = capture_fields(o.byteslice(0, Codec::ENTRY), off)
      kids << Capture.field('extra', off + Codec::ENTRY, extra.bytesize, Capture.hex(extra)) unless extra.empty?
      Capture.field(self.class::CAPTURE_NAME, off, o.bytesize, nil, to_s, children: kids)
    end

    # A metric as the pane shows it.
    def self.metric_text(value)
      value == 16 ? '16 infinity' : value.to_s
    end

    def to_shex
      Codec.hex(encode)
    end

    def ==(other)
      other.class == self.class && encode == other.encode
    end
    alias eql? ==

    def hash
      [self.class, encode].hash
    end

    private

    # Fewer than 20 octets cannot be an entry; more are kept as extra.
    def whole(octets)
      raise ArgumentError, "an entry is #{Codec::ENTRY} octets, got #{octets.bytesize}" if octets.bytesize < Codec::ENTRY

      @extra = octets.byteslice(Codec::ENTRY..) if octets.bytesize > Codec::ENTRY
      octets
    end

    def take_extra(h)
      @extra = Codec.binary(h[:extra]) if h.key?(:extra)
      h.except(:extra)
    end

    def known!(h, keys)
      unknown = h.keys - keys
      raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?
    end

    # A RIP-1 entry (RFC 2453 3.6, RFC 1058 3.1): AFI, IPv4 address and
    # metric, and three fields that must be zero, kept as they came:
    # two octets after the AFI, and two of four octets after the address.
    #
    #   V1.new(address: '10.1.0.0', metric: 1)
    #   V1.new(address: '10.1.0.0', metric: 1, must_be_zero: [0, 0xffffff00, 0])  # wrong on purpose
    class V1 < Entry
      CAPTURE_NAME = 'RIP-1 entry'
      attr_reader :afi, :address, :metric, :must_be_zero

      private def capture_fields(o, off)
        Capture.numbers(o, off, [['address family', 2, ->(v) { v == AFI_INET ? '2 IPv4' : v.to_s }],
                                 ['must be zero', 2]]) +
          [Capture.address('address', o, 4, 4, off)] +
          Capture.numbers(o.byteslice(8, 12), off + 8,
                          [['must be zero', 4], ['must be zero', 4], ['metric', 4, Entry.method(:metric_text)]])
      end

      private def own_encode
        z1, z2, z3 = @must_be_zero
        [@afi, z1].pack('nn').b << Codec.ipv4_octets(@address) << [z2, z3, @metric].pack('NNN')
      end

      private def own_hash
        h = { address: @address, metric: @metric }
        h[:afi] = @afi unless @afi == AFI_INET
        h[:must_be_zero] = @must_be_zero if @must_be_zero.any?(&:positive?)
        h
      end

      # tcpdump 4.99's: "10.99.11.0, metric: 1", "AFI 0, 0.0.0.0, metric: 16".
      def to_s
        "#{"AFI #{@afi}, " unless @afi == AFI_INET}#{@address}, metric: #{@metric}"
      end

      # Read the fields from wire octets, as the constructor does with a
      # String, and answer self (routescope protocol-conventions.md, part 1).
      def parse(octets)
        whole(octets)
        @afi, z1 = octets.unpack('nn')
        @address = Codec.address_text(octets.byteslice(4, 4))
        z2, z3, @metric = octets.byteslice(8, 12).unpack('NNN')
        @must_be_zero = [z1, z2, z3]
        self
      end

      private

      def assign(h)
        known!(h, %i[afi address metric must_be_zero])
        @afi = Codec.int('AFI', h.fetch(:afi, AFI_INET), Codec::U16)
        @address = Codec.address_text(Codec.ipv4_octets(h.fetch(:address, '0.0.0.0')))
        @metric = Codec.int('metric', h.fetch(:metric, 1), Codec::U32)
        z = Array(h.fetch(:must_be_zero, [0, 0, 0]))
        raise ArgumentError, 'must_be_zero is three values' unless z.size == 3

        @must_be_zero = [Codec.int('must be zero', z[0], Codec::U16),
                         Codec.int('must be zero', z[1], Codec::U32), Codec.int('must be zero', z[2], Codec::U32)]
      end
    end

    # A RIP-2 entry (RFC 2453 4): AFI, route tag, IPv4 address, subnet
    # mask, next hop and metric. A contiguous mask is written as a prefix
    # length; any other is kept as an address.
    #
    #   V2.new(prefix: '10.1.0.0/16', metric: 2)
    #   V2.new(prefix: '10.1.0.0/16', metric: 2, tag: 7, next_hop: '10.0.0.3')
    #   V2.new(address: '10.1.0.0', mask: '255.0.255.0', metric: 2)   # wrong on purpose
    class V2 < Entry
      CAPTURE_NAME = 'RIP-2 entry'
      attr_reader :afi, :tag, :address, :mask, :next_hop, :metric

      private def capture_fields(o, off)
        Capture.numbers(o, off, [['address family', 2, ->(v) { v == AFI_INET ? '2 IPv4' : v.to_s }],
                                 ['route tag', 2, ->(v) { format('0x%04x', v) }]]) +
          [Capture.address('address', o, 4, 4, off),
           Capture.field('subnet mask', off + 8, 4, Capture.hex(o.byteslice(8, 4)),
                         "#{@mask}#{" (/#{length})" if length}"),
           Capture.field('next hop', off + 12, 4, Capture.hex(o.byteslice(12, 4)),
                         @next_hop == '0.0.0.0' ? '0.0.0.0 (the sender)' : @next_hop)] +
          Capture.numbers(o.byteslice(16, 4), off + 16, [['metric', 4, Entry.method(:metric_text)]])
      end

      # The prefix length, or nil when the mask is not contiguous.
      def length
        Codec.mask_length(Codec.ipv4_octets(@mask))
      end

      # "10.1.0.0/16", or "10.1.0.0/255.0.255.0" for a mask that is not
      # contiguous.
      def prefix
        "#{@address}/#{length || @mask}"
      end

      private def own_encode
        [@afi, @tag].pack('nn').b << Codec.ipv4_octets(@address) << Codec.ipv4_octets(@mask) <<
          Codec.ipv4_octets(@next_hop) << [@metric].pack('N')
      end

      private def own_hash
        h = length ? { prefix: prefix } : { address: @address, mask: @mask }
        h[:metric] = @metric
        h[:afi] = @afi unless @afi == AFI_INET
        h[:tag] = @tag unless @tag.zero?
        h[:next_hop] = @next_hop unless @next_hop == '0.0.0.0'
        h
      end

      # tcpdump 4.99's: "AFI IPv4,        10.1.1.0/24, tag 0x0000, metric: 1, next-hop: self".
      def to_s
        format('AFI %<afi>s, %<address>15s/%<len>-2s, tag 0x%<tag>04x, metric: %<metric>u, next-hop: %<nh>s',
               afi: @afi == AFI_INET ? 'IPv4' : @afi, address: @address, len: length || @mask, tag: @tag,
               metric: @metric, nh: @next_hop == '0.0.0.0' ? 'self' : @next_hop)
      end

      # Read the fields from wire octets, as the constructor does with a
      # String, and answer self (routescope protocol-conventions.md, part 1).
      def parse(octets)
        whole(octets)
        @afi, @tag = octets.unpack('nn')
        @address = Codec.address_text(octets.byteslice(4, 4))
        @mask = Codec.address_text(octets.byteslice(8, 4))
        @next_hop = Codec.address_text(octets.byteslice(12, 4))
        @metric = octets.byteslice(16, 4).unpack1('N')
        self
      end

      private

      def assign(h)
        known!(h, %i[afi tag prefix address mask next_hop metric])
        if h.key?(:prefix)
          raise ArgumentError, 'give prefix, or address and mask, not both' if h.key?(:address) || h.key?(:mask)

          address, len = Codec.split_prefix(h[:prefix])
          @mask = Codec.address_text(Codec.mask_octets(Codec.int('prefix length', len, 32)))
        else
          address = h.fetch(:address, '0.0.0.0')
          @mask = Codec.address_text(Codec.ipv4_octets(h.fetch(:mask, '0.0.0.0')))
        end
        @address = Codec.address_text(Codec.ipv4_octets(address))
        @afi = Codec.int('AFI', h.fetch(:afi, AFI_INET), Codec::U16)
        @tag = Codec.int('tag', h.fetch(:tag, 0), Codec::U16)
        @next_hop = Codec.address_text(Codec.ipv4_octets(h.fetch(:next_hop, '0.0.0.0')))
        @metric = Codec.int('metric', h.fetch(:metric, 1), Codec::U32)
      end
    end

    # A RIPng entry (RFC 2080 2.1): IPv6 prefix, route tag, prefix length
    # and a one octet metric. A metric of 0xFF makes it a next hop
    # instead, NgNextHop.
    #
    #   Ng.new(prefix: '2001:db8::/48', metric: 1)
    #   Ng.new(prefix: '2001:db8::/200', metric: 1)   # wrong on purpose
    class Ng < Entry
      CAPTURE_NAME = 'RIPng entry'
      attr_reader :address, :tag, :length, :metric

      private def capture_fields(o, off)
        [Capture.address('prefix', o, 0, 16, off)] +
          Capture.numbers(o.byteslice(16, 4), off + 16, [['route tag', 2, ->(v) { format('0x%04x', v) }],
                                                         ['prefix length', 1], ['metric', 1, Entry.method(:metric_text)]])
      end

      def prefix
        "#{@address}/#{@length}"
      end

      private def own_encode
        Codec.ipv6_octets(@address) << [@tag, @length, @metric].pack('nCC')
      end

      private def own_hash
        h = { prefix: prefix, metric: @metric }
        h[:tag] = @tag unless @tag.zero?
        h
      end

      # tcpdump 4.99's: "2001:db8:1::/48 (1)". A tag, which that capture
      # did not show, follows as " tag 0x0007".
      def to_s
        "#{prefix} (#{@metric})#{format(' tag 0x%04x', @tag) unless @tag.zero?}"
      end

      # Read the fields from wire octets, as the constructor does with a
      # String, and answer self (routescope protocol-conventions.md, part 1).
      def parse(octets)
        whole(octets)
        @address = Codec.address_text(octets.byteslice(0, 16))
        @tag, @length, @metric = octets.byteslice(16, 4).unpack('nCC')
        self
      end

      private

      def assign(h)
        known!(h, %i[prefix tag metric])
        address, len = Codec.split_prefix(h.fetch(:prefix, '::/0'))
        @address = Codec.address_text(Codec.ipv6_octets(address))
        @length = Codec.int('prefix length', len, Codec::U8)
        @tag = Codec.int('tag', h.fetch(:tag, 0), Codec::U16)
        @metric = Codec.int('metric', h.fetch(:metric, 1), Codec::U8)
      end
    end

    # A RIPng next hop entry (RFC 2080 2.1.1): an IPv6 address, then two
    # and one octets that must be zero, and the metric 0xFF. It applies
    # to the entries after it, to the end of the message or the next one;
    # :: means the sender.
    #
    #   NgNextHop.new(next_hop: 'fe80::1')
    class NgNextHop < Entry
      METRIC = 0xff
      CAPTURE_NAME = 'RIPng next hop'

      private def capture_fields(o, off)
        [Capture.address('next hop', o, 0, 16, off)] +
          Capture.numbers(o.byteslice(16, 4), off + 16, [['must be zero', 2], ['must be zero', 1],
                                                         ['metric', 1, '255 next hop']])
      end

      attr_reader :next_hop, :must_be_zero

      def metric
        METRIC
      end

      private def own_encode
        Codec.ipv6_octets(@next_hop) << [@must_be_zero[0], @must_be_zero[1], METRIC].pack('nCC')
      end

      private def own_hash
        h = { next_hop: @next_hop }
        h[:must_be_zero] = @must_be_zero if @must_be_zero.any?(&:positive?)
        h
      end

      def to_s
        "next hop #{@next_hop}"
      end

      # Read the fields from wire octets, as the constructor does with a
      # String, and answer self (routescope protocol-conventions.md, part 1).
      def parse(octets)
        whole(octets)
        raise ArgumentError, 'a next hop entry has the metric 0xFF' unless octets.getbyte(19) == METRIC

        @next_hop = Codec.address_text(octets.byteslice(0, 16))
        @must_be_zero = octets.byteslice(16, 3).unpack('nC')
        self
      end

      private

      def assign(h)
        known!(h, %i[next_hop must_be_zero])
        @next_hop = Codec.address_text(Codec.ipv6_octets(h.fetch(:next_hop, '::')))
        z = Array(h.fetch(:must_be_zero, [0, 0]))
        raise ArgumentError, 'must_be_zero is two values' unless z.size == 2

        @must_be_zero = [Codec.int('must be zero', z[0], Codec::U16), Codec.int('must be zero', z[1], Codec::U8)]
      end
    end

    # AF_INET, the one AFI of RIP-1 and RIP-2 routes (RFC 2453 3.6).
    AFI_INET = 2

    # A RIPng entry from its 20 octets: a next hop when the metric is 0xFF
    # (RFC 2080 2.1.1).
    def self.ng(octets)
      octets.getbyte(19) == NgNextHop::METRIC ? NgNextHop.new(octets) : Ng.new(octets)
    end
  end
end
