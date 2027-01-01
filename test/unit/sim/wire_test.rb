#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'rip/sim/wire'

# The headers rip4r-sim builds for a forged source. Sent over the wire as
# root: test/interop/sim_test.rb.
class SimWire_Test < Test::Unit::TestCase
  include RIP

  def test_a_datagram
    d = Sim::Wire.datagram('hello'.b, source: '10.9.9.2', to: '224.0.0.9', port: 520, source_port: 1520, ttl: 1)
    assert_equal 33, d.bytesize
    assert_equal [0x45, 0, 33, 0, 0, 1, 17], d.unpack('CCnnnCC')
    assert_equal ['10.9.9.2', '224.0.0.9'], [d[12, 4], d[16, 4]].map { IPAddr.ntop(_1) }
    assert_equal [1520, 520, 13], d[20, 6].unpack('nnn')
    assert_equal 'hello', d[28..]
    # RFC 768: the sum over the pseudo-header and the datagram, its
    # checksum included, is all ones.
    pseudo = d[12, 8] + [0, 17, 13].pack('CCn')
    assert_equal 0, Sim::Wire.checksum(pseudo + d[20..])
  end

  def test_checksum
    # RFC 1071 4.1's example: 00 01 f2 03 f4 f5 f6 f7 sums to ddf2.
    assert_equal 0xffff - 0xddf2, Sim::Wire.checksum(["0001f203f4f5f6f7"].pack('H*'))
    assert_equal 0xffff - 0x0100, Sim::Wire.checksum("\x01".b), 'an odd length is padded with a zero'
  end
end
