#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'ipaddr'

module RIP
  # What the codec classes share: field checks, addresses in their text
  # form, and the size of a route entry.
  module Codec
    U8 = 0xff
    U16 = 0xffff
    U32 = 0xffff_ffff

    # Every entry is 20 octets: RIP-1 and RIP-2 (RFC 2453 3.6, 4), the
    # authentication entry (4.1) and RIPng's (RFC 2080 2.1).
    ENTRY = 20

    # The header: command, version, two octets "must be zero" (RFC 2453
    # 3.6, RFC 2080 2.1). RFC 4822 2.1 names them Routing Domain.
    HEADER = 4

    module_function

    def binary(octets)
      String.new(octets, encoding: Encoding::BINARY)
    end

    # An Integer that fits 0..max, else ArgumentError: the one thing a
    # constructor refuses, since a wider value cannot be sent at all.
    def int(name, value, max)
      return value if value.is_a?(Integer) && value.between?(0, max)

      raise ArgumentError, "#{name} #{value.inspect} does not fit (0 to #{max})"
    end

    # Octets of exactly size, else ArgumentError.
    def octets(name, value, size)
      v = binary(value.to_s)
      return v if v.bytesize == size

      raise ArgumentError, "#{name} is #{v.bytesize} octets, not #{size}"
    end

    def ipv4_octets(text)
      addr = IPAddr.new(text.to_s)
      raise ArgumentError, "#{text.inspect} is not an IPv4 address" unless addr.ipv4?

      addr.hton.b
    rescue IPAddr::Error
      raise ArgumentError, "#{text.inspect} is not an IPv4 address"
    end

    def ipv6_octets(text)
      addr = IPAddr.new(text.to_s)
      raise ArgumentError, "#{text.inspect} is not an IPv6 address" unless addr.ipv6?

      addr.hton.b
    rescue IPAddr::Error
      raise ArgumentError, "#{text.inspect} is not an IPv6 address"
    end

    # An address of 4 or 16 octets in its text form.
    def address_text(octets)
      IPAddr.new_ntoh(octets).to_s
    end

    # The mask of a prefix length, as four octets.
    def mask_octets(length)
      [(U32 << (32 - length)) & U32].pack('N').b
    end

    # The prefix length of a contiguous mask, or nil for one that is not.
    def mask_length(octets)
      bits = octets.unpack1('N')
      len = 32 - (~bits & U32).bit_length
      mask_octets(len) == octets ? len : nil
    end

    # "10.1.0.0/16" as [address, length]. The address is kept as written,
    # host bits included: a prefix can be wrong on purpose.
    def split_prefix(text)
      address, length = text.to_s.split('/', 2)
      raise ArgumentError, "prefix #{text.inspect} has no length" if length.nil?

      [address, Integer(length, 10)]
    rescue ArgumentError, TypeError
      raise ArgumentError, "prefix #{text.inspect} is not ADDRESS/LENGTH"
    end

    def hex(octets)
      octets.unpack1('H*')
    end
  end
end
