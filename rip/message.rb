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
require 'rip/entry'
require 'rip/auth'

module RIP
  # A RIP-1 or RIP-2 message (RFC 2453 3.6, 4): command, version, two
  # octets that must be zero, then route entries of 20 octets.
  #
  #   |  command (1)  |  version (1)  |       must be zero (2)        |
  #   |                         RIP Entry (20)                        |
  #
  #   Message.new(command: :response, version: 2,
  #               entries: [{ prefix: '10.1.0.0/16', metric: 2 }])
  #   Message.new(command: :response, version: 0, entries: [{ metric: 17 }])  # wrong on purpose
  #   Message.new(octets)
  #   Message.new(other)
  #
  # The version picks the kind of entry: V1 for versions 0 and 1, V2 for
  # 2 and later. In version 2 and later, a first entry with the AFI
  # 0xFFFF is the authentication (4.1), apart from the entries as auth:.
  # Type 3 sets where the entries end, its Packet Length, and what
  # follows is its trailer (RFC 4822 2.1).
  #
  # A command other than 1 and 2 is kept as its number. Octets after the
  # last whole entry are kept as extra:.
  class Message
    COMMANDS = { 1 => :request, 2 => :response }.freeze
    CODES = COMMANDS.invert.freeze
    PORT = 520

    # The most entries a message holds, the authentication entry counted
    # (RFC 2453 3.6: "between 1 and 25"; 4.1: "at most, 24" with it).
    MAX_ENTRIES = 25
    # The most octets a message holds, UDP and IP headers not counted
    # (RFC 1058 3.1). RFC 2453 counts entries instead; a keyed digest's
    # trailer comes after them, and the Router keeps it within this.
    MAX_OCTETS = 512

    attr_reader :version, :must_be_zero, :auth, :entries, :extra

    def initialize(arg = nil, **fields)
      case arg
      when nil then assign(fields)
      when Hash then assign(arg)
      when String then parse(Codec.binary(arg))
      when Message
        # Message::Ng is a Message too, but its entries are not.
        raise ArgumentError, "a #{arg.class.name} is not a #{self.class.name}" unless arg.instance_of?(self.class)

        parse(arg.encode)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    # :request, :response, or the number of any other command.
    def command
      COMMANDS.fetch(@command, @command)
    end

    def request?
      @command == CODES[:request]
    end

    def response?
      @command == CODES[:response]
    end

    # A request for the whole table (RFC 2453 3.9.1): exactly one entry,
    # with the AFI 0 and the metric 16. The authentication entry does not
    # count (erratum 3437).
    def whole_table?
      request? && @entries.size == 1 && @entries[0].afi.zero? && @entries[0].metric == 16
    end

    def encode
      body = @entries.map(&:encode).join.b << @extra
      head = [@command, @version, @must_be_zero].pack('CCn').b
      return head << body unless @auth

      head << @auth.entry(Codec::HEADER + Codec::ENTRY + body.bytesize) << body << @auth.trailer
    end

    def to_shex
      Codec.hex(encode)
    end

    # The message's fields for the packet pane, from off octets into the
    # frame: the header, the authentication entry, each entry, extra
    # octets, and a keyed digest's trailer (RIP::Capture).
    def to_capture(off = 0)
      o = encode
      kids = Capture.numbers(o, off, [['command', 1, ->(v) { COMMANDS.key?(v) ? "#{v} #{COMMANDS[v].capitalize}" : v.to_s }],
                                      ['version', 1], ['must be zero', 2]])
      at = Codec::HEADER
      if @auth
        kids << @auth.capture_entry(o.byteslice(at, Codec::ENTRY), off + at)
        at += Codec::ENTRY
      end
      @entries.each do |e|
        kids << e.to_capture(off + at)
        at += e.encode.bytesize
      end
      unless @extra.empty?
        kids << Capture.field('extra', off + at, @extra.bytesize, Capture.hex(@extra))
        at += @extra.bytesize
      end
      kids << trailer_capture(o.byteslice(at..), off + at) if at < o.bytesize
      Capture.field(capture_name, off, o.bytesize, nil, to_s, children: kids)
    end

    def to_hash
      h = { command: command, version: @version }
      h[:auth] = @auth.to_hash if @auth
      h[:entries] = @entries.map(&:to_hash)
      h[:must_be_zero] = @must_be_zero unless @must_be_zero.zero?
      h[:extra] = @extra unless @extra.empty?
      h
    end

    # tcpdump 4.99's line: "RIPv2, Response, length: 44". The length is
    # the UDP payload's.
    def to_s
      name = COMMANDS.key?(@command) ? command.to_s.capitalize : "command #{@command}"
      "RIPv#{@version}, #{name}, length: #{encode.bytesize}"
    end

    def ==(other)
      other.class == self.class && encode == other.encode
    end
    alias eql? ==

    def hash
      [self.class, encode].hash
    end

    # Read the fields from wire octets, as the constructor does with a
    # String, and answer self (routescope protocol-conventions.md, part 1).
    def parse(octets)
      raise ArgumentError, "a RIP message is at least #{Codec::HEADER} octets, got #{octets.bytesize}" \
        if octets.bytesize < Codec::HEADER

      @command, @version, @must_be_zero = octets.unpack('CCn')
      body = octets.byteslice(Codec::HEADER..)
      @auth = nil
      if auth_first?(body)
        body = parse_auth(body)
      end
      read_entries(body)
      self
    end

    private

    def capture_name = 'RIP'

    # RFC 4822 2.1's trailer: 0xFFFF, 0x0001, then the digest; anything
    # else is shown as its octets.
    def trailer_capture(o, off)
      return Capture.field('trailer', off, o.bytesize, Capture.hex(o)) unless o.start_with?(Auth::Crypto::TRAILER)

      kids = Capture.numbers(o, off, [['address family', 2, '0xffff authentication'], ['type', 2, '1 trailer']])
      kids << Capture.field('authentication data', off + 4, o.bytesize - 4, Capture.hex(o.byteslice(4..))) if o.bytesize > 4
      Capture.field('Authentication trailer', off, o.bytesize, nil, "#{o.bytesize - 4} octets of digest", children: kids)
    end

    def entry_class
      @version >= 2 ? Entry::V2 : Entry::V1
    end

    # The authentication entry is the first, in version 2 and later only
    # (RFC 2453 4.1).
    def auth_first?(body)
      @version >= 2 && body.bytesize >= Codec::ENTRY && body.unpack1('n') == Auth::AFI
    end

    # The entries' octets, with the authentication entry and any trailer
    # taken off. Type 3's Packet Length counts from the header (RFC 4822
    # 2.1); one that lies is kept, and the entries end at the nearest
    # place the octets allow.
    def parse_auth(body)
      entry = body.byteslice(0, Codec::ENTRY)
      unless entry.byteslice(2, 2).unpack1('n') == Auth::CRYPTO
        @auth = Auth.new(entry)
        return body.byteslice(Codec::ENTRY..)
      end

      length = entry.byteslice(4, 2).unpack1('n')
      stop = (length - Codec::HEADER).clamp(Codec::ENTRY, body.bytesize)
      inner = body.byteslice(Codec::ENTRY...stop)
      @auth = Auth::Crypto.new(entry + body.byteslice(stop..)).computed(Codec::HEADER + stop)
      inner
    end

    def read_entries(body)
      whole = body.bytesize / Codec::ENTRY * Codec::ENTRY
      @entries = (0...whole).step(Codec::ENTRY).map { new_entry(body.byteslice(_1, Codec::ENTRY)) }
      @extra = body.byteslice(whole..)
    end

    def new_entry(octets)
      entry_class.new(octets)
    end

    def assign(h)
      unknown = h.keys - %i[command version must_be_zero auth entries extra]
      raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?

      command = h.fetch(:command, :response)
      @command = Codec.int('command', CODES.fetch(command, command), Codec::U8)
      @version = Codec.int('version', h.fetch(:version, default_version), Codec::U8)
      @must_be_zero = Codec.int('must be zero', h.fetch(:must_be_zero, 0), Codec::U16)
      @auth = assign_auth(h[:auth])
      @entries = Array(h.fetch(:entries, [])).map { build_entry(_1) }
      @extra = Codec.binary(h.fetch(:extra, ''))
    end

    def default_version
      2
    end

    def assign_auth(auth)
      auth && Auth.new(auth)
    end

    def build_entry(entry)
      entry.is_a?(Entry) ? entry : entry_class.new(entry)
    end

    # A RIPng message (RFC 2080 2.1): the same header, then 20 octet
    # entries, routes and next hops, on UDP port 521. It has no
    # authentication entry; the version is 1.
    #
    #   Message::Ng.new(command: :response, entries: [{ next_hop: 'fe80::1' },
    #                                                 { prefix: '2001:db8::/48', metric: 1 }])
    class Ng < Message
      PORT = 521

      # A request for the whole table (RFC 2080 2.4.1): exactly one entry,
      # the prefix :: of length 0, the metric 16.
      def whole_table?
        e = @entries[0]
        request? && @entries.size == 1 && e.is_a?(Entry::Ng) && e.address == '::' && e.length.zero? && e.metric == 16
      end

      # tcpdump 4.99's: "ripng-req dump" for a whole table request,
      # "ripng-resp 3: 2001:db8:1::/48 (1) 2001:db8:1:1::/64 (1) ...".
      def to_s
        return 'ripng-req dump' if whole_table?

        name = { request: 'ripng-req', response: 'ripng-resp' }.fetch(command, "ripng command #{@command}")
        "#{name} #{@entries.size}:#{@entries.map { " #{_1}" }.join}"
      end

      private

      def capture_name = 'RIPng'

      def auth_first?(_body)
        false
      end

      def new_entry(octets)
        Entry.ng(octets)
      end

      def default_version
        1
      end

      def assign_auth(auth)
        raise ArgumentError, 'RIPng has no authentication entry' if auth

        nil
      end

      def build_entry(entry)
        return entry if entry.is_a?(Entry)

        entry.key?(:next_hop) ? Entry::NgNextHop.new(entry) : Entry::Ng.new(entry)
      end
    end
  end
end
