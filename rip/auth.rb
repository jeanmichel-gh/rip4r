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
  # The authentication entry of RIP-2: the first entry of a message, with
  # the AFI 0xFFFF (RFC 2453 4.1). Its type says the rest:
  #
  #   Password   type 2, a clear text password (RFC 2453 4.1)
  #   Crypto     type 3, a key, a sequence number and a trailer that
  #              holds the digest (RFC 4822 2.1)
  #   Unknown    any other type, its 16 octets kept
  #
  #   Auth.new(type: :password, password: 'secret')
  #   Auth.new(type: :crypto, key_id: 1, sequence: 7, digest: "\x00" * 16)
  #   Auth.new(octets)
  #
  # Nothing is validated, and no digest is computed here: a digest is
  # octets, right or wrong on purpose. Computing it is the router's.
  module Auth
    AFI = 0xffff
    PASSWORD = 2
    CRYPTO = 3

    # The kind of an authentication entry, from a Hash, its octets or an
    # instance.
    def self.new(arg)
      case arg
      when Base then arg.class.new(arg)
      when String
        raise ArgumentError, "an authentication entry is #{Codec::ENTRY} octets at least" if arg.bytesize < Codec::ENTRY

        class_for(arg.byteslice(2, 2).unpack1('n')).new(arg)
      when Hash
        type = arg.fetch(:type) { raise ArgumentError, 'an authentication entry needs its type' }
        class_for(type).new(arg)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    # The authentication types, found through a registry as isis's TLVs
    # are (routescope protocol-conventions.md, part 1): type number =>
    # class, and the name a Hash gives => class. A type not registered
    # is read as Unknown, kept with its octets.
    @by_type = {}
    @by_key = {}

    class << self
      attr_reader :by_type, :by_key

      def register(type, key, klass)
        @by_type[type] = klass
        @by_key[key] = klass
        klass
      end

      # The class for a type number, or a registered name.
      def class_for(type)
        case type
        when Integer then @by_type.fetch(type, Unknown)
        when Symbol then @by_key.fetch(type) { raise ArgumentError, "unknown authentication type #{type.inspect}" }
        else raise ArgumentError, "unknown authentication type #{type.inspect}"
        end
      end

      # The name class_for had in step 1, kept.
      alias klass_of class_for
    end

    # What the three kinds share.
    class Base
      def initialize(arg = nil, **fields)
        case arg
        when nil then assign(take_extra(fields))
        when Hash then assign(take_extra(arg))
        when String then parse(Codec.binary(arg))
        when self.class then parse(arg.encode)
        else raise ArgumentError, "invalid argument, #{arg.inspect}"
        end
      end

      # Octets past the 20, kept when the entry is read alone or built
      # with extra:, and written back (as ldp4r: an object read alone
      # keeps every octet it is given). Crypto keeps every octet after
      # its 20 as its trailer instead.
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

      # The 20 octets of the entry. packet_length matters to Crypto alone.
      def entry(_packet_length = nil)
        encode.byteslice(0, Codec::ENTRY)
      end

      # The octets after the entries: Crypto's trailer, else the extra
      # octets, so a message writes them back too.
      def trailer
        extra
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

      def known!(h, keys)
        unknown = h.keys - keys
        raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?
      end

      def take_extra(h)
        @extra = Codec.binary(h[:extra]) if h.key?(:extra)
        h.except(:extra)
      end

      def keep_extra(octets)
        @extra = octets.byteslice(Codec::ENTRY..) if octets.bytesize > Codec::ENTRY
      end

      def head(octets, type)
        raise ArgumentError, "an authentication entry is #{Codec::ENTRY} octets, got #{octets.bytesize}" \
          if octets.bytesize < Codec::ENTRY
        raise ArgumentError, 'an authentication entry has the AFI 0xFFFF' unless octets.unpack1('n') == AFI
        raise ArgumentError, "not authentication type #{type}" unless type.nil? || octets.byteslice(2, 2).unpack1('n') == type
      end
    end

    # Type 2 (RFC 2453 4.1): 16 octets of password, "left-justified and
    # padded to the right with nulls". The nulls at the end are not part
    # of the password; a password of more than 16 octets cannot be sent.
    class Password < Base
      attr_reader :password

      # The entry's fields, from its 20 octets as the message wrote them.
      def capture_entry(o, off)
        kids = Capture.numbers(o, off, [['address family', 2, '0xffff authentication'],
                                        ['authentication type', 2, '2 simple password']])
        kids << Capture.field('password', off + 4, 16, Capture.hex(o.byteslice(4, 16)), @password)
        Capture.field('Authentication', off, Codec::ENTRY, nil, to_s, children: kids)
      end

      def type
        :password
      end

      private def own_encode
        [AFI, PASSWORD].pack('nn').b << @password.ljust(16, "\x00".b)
      end

      private def own_hash
        { type: :password, password: @password }
      end

      # tcpdump 4.99's: "Simple Text Authentication data: secret".
      def to_s
        "Simple Text Authentication data: #{@password}"
      end

      # Read the fields from wire octets, as the constructor does with a
      # String, and answer self (routescope protocol-conventions.md, part 1).
      def parse(octets)
        head(octets, PASSWORD)
        keep_extra(octets)

        @password = octets.byteslice(4, 16).sub(/\x00+\z/n, '')
        self
      end

      private

      def assign(h)
        known!(h, %i[type password])
        @password = Codec.binary(h.fetch(:password, ''))
        raise ArgumentError, "a password is 16 octets at most, got #{@password.bytesize}" if @password.bytesize > 16
      end
    end

    # Type 3 (RFC 4822 2.1). The entry holds the RIPv2 Packet Length, the
    # offset from the header to the end of the entries; the Key ID; the
    # Authentication Data Length; the Sequence Number; and eight octets
    # reserved, must be zero. The trailer, after the entries, is 0xFFFF,
    # 0x0001 and the Authentication Data, the digest.
    #
    # packet_length is worked out by the message unless given. Alone, the
    # entry has no entries after it, so its packet length is 24.
    # auth_data_length is the digest's size unless given: FRR 10.7.1's
    # ripd sends 20 for a 16 octet keyed MD5 digest, unless configured
    # with "auth-length rfc" (test/fixtures/frr-md5.pcap, frr-md5rfc.pcap).
    #
    # The octets are the entry then the trailer. A trailer that does not
    # start with 0xFFFF 0x0001 is kept whole as trailer:.
    class Crypto < Base
      TRAILER = [AFI, 1].pack('nn').b.freeze
      ALONE = Codec::HEADER + Codec::ENTRY

      attr_reader :key_id, :sequence, :reserved, :trailer

      def capture_entry(o, off)
        kids = Capture.numbers(o, off, [['address family', 2, '0xffff authentication'],
                                        ['authentication type', 2, '3 keyed message digest'],
                                        ['packet length', 2], ['key ID', 1], ['auth data length', 1],
                                        ['sequence number', 4], ['must be zero', 4], ['must be zero', 4]])
        # to_s is the entry alone's; in a message the wire's Packet Length
        # counts the entries too, so the summary reads the octets.
        pl, key, adl, seq, z1, z2 = o.byteslice(4, 16).unpack('nCCNNN')
        Capture.field('Authentication', off, Codec::ENTRY, nil,
                      "Auth header: Packet Len #{pl}, Key-ID #{key}, Auth Data Len #{adl}, SeqNo #{seq}, MBZ #{z1}, MBZ #{z2}",
                      children: kids)
      end

      def type
        :crypto
      end

      # The Packet Length field, as given or as read: nil when it is the
      # one the message works out.
      def packet_length
        @packet_length
      end

      def auth_data_length
        @auth_data_length || digest.bytesize
      end

      # The Authentication Data: the trailer after 0xFFFF 0x0001.
      def digest
        @trailer.start_with?(TRAILER) ? @trailer.byteslice(4..) : String.new
      end

      # The entry's 20 octets. A length the codec works out must fit its
      # field, or it raises; one given on purpose is sent as it is
      # (RFC 4822 2.1: Packet Length is 16 bits, Auth Data Length 8).
      def entry(packet_length = nil)
        pl = @packet_length || Codec.int('worked out packet length', packet_length || ALONE, Codec::U16)
        adl = @auth_data_length || Codec.int('worked out auth data length', digest.bytesize, Codec::U8)
        [AFI, CRYPTO, pl, @key_id, adl, @sequence, @reserved[0], @reserved[1]].pack('nnnCCNNN').b
      end

      def encode
        entry << @trailer
      end

      # The same entry inside a message whose entries end at
      # packet_length: the Packet Length is left out when it is that one,
      # and kept otherwise, 24 included.
      def extra
        String.new
      end

      def computed(packet_length)
        read = @packet_length || ALONE
        h = to_hash.except(:packet_length)
        h[:packet_length] = read unless read == packet_length
        Crypto.new(h)
      end

      def to_hash
        h = { type: :crypto, key_id: @key_id, sequence: @sequence }
        if @trailer.start_with?(TRAILER)
          h[:digest] = digest
        else
          h[:trailer] = @trailer
        end
        h[:packet_length] = @packet_length if @packet_length
        h[:auth_data_length] = @auth_data_length if @auth_data_length
        h[:reserved] = @reserved if @reserved.any?(&:positive?)
        h
      end

      # tcpdump 4.99's -v line: "Auth header: Packet Len 44, Key-ID 1,
      # Auth Data Len 20, SeqNo 0, MBZ 0, MBZ 0".
      def to_s
        "Auth header: Packet Len #{@packet_length || ALONE}, Key-ID #{@key_id}, Auth Data Len #{auth_data_length}, " \
          "SeqNo #{@sequence}, MBZ #{@reserved[0]}, MBZ #{@reserved[1]}"
      end

      # Read the fields from wire octets, as the constructor does with a
      # String, and answer self (routescope protocol-conventions.md, part 1).
      def parse(octets)
        head(octets, CRYPTO)
        pl, @key_id, adl, @sequence, r1, r2 = octets.byteslice(4, 16).unpack('nCCNNN')
        @reserved = [r1, r2]
        @trailer = octets.byteslice(Codec::ENTRY..)
        @packet_length = pl == ALONE ? nil : pl
        @auth_data_length = adl == digest.bytesize ? nil : adl
        self
      end

      private

      def take_extra(h)
        h
      end

      def assign(h)
        known!(h, %i[type key_id sequence digest trailer packet_length auth_data_length reserved])
        raise ArgumentError, 'give digest or trailer, not both' if h.key?(:digest) && h.key?(:trailer)

        @key_id = Codec.int('Key ID', h.fetch(:key_id, 1), Codec::U8)
        @sequence = Codec.int('sequence number', h.fetch(:sequence, 0), Codec::U32)
        @trailer = h.key?(:trailer) ? Codec.binary(h[:trailer]) : TRAILER.dup << Codec.binary(h.fetch(:digest, ''))
        @packet_length = h.key?(:packet_length) ? Codec.int('packet length', h[:packet_length], Codec::U16) : nil
        @auth_data_length = h.key?(:auth_data_length) ? Codec.int('auth data length', h[:auth_data_length], Codec::U8) : nil
        r = Array(h.fetch(:reserved, [0, 0]))
        raise ArgumentError, 'reserved is two values' unless r.size == 2

        @reserved = r.map { Codec.int('reserved', _1, Codec::U32) }
      end
    end

    # Any other authentication type: its 16 octets kept, and sent back.
    class Unknown < Base
      attr_reader :type, :value

      def capture_entry(o, off)
        kids = Capture.numbers(o, off, [['address family', 2, '0xffff authentication'], ['authentication type', 2]])
        kids << Capture.field('authentication data', off + 4, 16, Capture.hex(o.byteslice(4, 16)))
        Capture.field('Authentication', off, Codec::ENTRY, nil, to_s, children: kids)
      end

      private def own_encode
        [AFI, @type].pack('nn').b << @value
      end

      private def own_hash
        { type: @type, value: @value }
      end

      def to_s
        "Authentication type #{@type}, #{Codec.hex(@value)}"
      end

      # Read the fields from wire octets, as the constructor does with a
      # String, and answer self (routescope protocol-conventions.md, part 1).
      def parse(octets)
        head(octets, nil)
        keep_extra(octets)

        @type = octets.byteslice(2, 2).unpack1('n')
        @value = octets.byteslice(4, 16)
        self
      end

      private

      def assign(h)
        known!(h, %i[type value])
        @type = Codec.int('authentication type', h.fetch(:type), Codec::U16)
        @value = Codec.octets('value', h.fetch(:value, "\x00".b * 16), 16)
      end
    end

    register(PASSWORD, :password, Password)
    register(CRYPTO, :crypto, Crypto)
  end
end
