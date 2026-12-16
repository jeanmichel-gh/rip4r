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

require 'test/unit'
require 'rip/entry'
require 'rip/message'

class Entry_Test < Test::Unit::TestCase
  include RIP

  def four_ways(klass, h)
    e = klass.new(h)
    assert_equal e, klass.new(**h)
    assert_equal e, klass.new(e.encode)
    assert_equal e, klass.new(e)
    assert_equal h, e.to_hash
    assert_equal 20, e.encode.bytesize
    e
  end

  def test_v1_four_ways_and_wire
    e = four_ways(Entry::V1, { address: '10.1.0.0', metric: 2 })
    assert_equal '000200000a010000000000000000000000000002', e.to_shex
    assert_equal '10.1.0.0, metric: 2', e.to_s
  end

  def test_v1_keeps_must_be_zero
    e = four_ways(Entry::V1, { address: '10.1.0.0', metric: 2, must_be_zero: [1, 0xffffff00, 3] })
    assert_equal '000200010a010000ffffff000000000300000002', e.to_shex
  end

  def test_v1_request_entry_as_tcpdump_prints_it
    e = four_ways(Entry::V1, { address: '0.0.0.0', metric: 16, afi: 0 })
    assert_equal 'AFI 0, 0.0.0.0, metric: 16', e.to_s
  end

  def test_v2_four_ways_and_wire
    e = four_ways(Entry::V2, { prefix: '10.1.0.0/16', metric: 2, tag: 7, next_hop: '10.0.0.3' })
    assert_equal '000200070a010000ffff00000a00000300000002', e.to_shex
    assert_equal 16, e.length
    assert_equal 'AFI IPv4,        10.1.0.0/16, tag 0x0007, metric: 2, next-hop: 10.0.0.3', e.to_s
  end

  def test_v2_mask_that_is_not_contiguous
    e = four_ways(Entry::V2, { address: '10.1.0.0', mask: '255.0.255.0', metric: 2 })
    assert_nil e.length
    assert_equal '10.1.0.0/255.0.255.0', e.prefix
  end

  def test_v2_keeps_host_bits_and_any_afi_and_metric
    four_ways(Entry::V2, { prefix: '10.1.1.1/16', metric: 0xffff_ffff, afi: 0xffff })
  end

  def test_v2_whole_table_request_as_tcpdump_prints_it
    e = Entry::V2.new(prefix: '0.0.0.0/0', metric: 16, afi: 0)
    assert_equal 'AFI 0,         0.0.0.0/0 , tag 0x0000, metric: 16, next-hop: self', e.to_s
  end

  def test_ng_four_ways_and_wire
    e = four_ways(Entry::Ng, { prefix: '2001:db8::/48', metric: 1, tag: 9 })
    assert_equal '20010db8000000000000000000000000' \
                 '00093001', e.to_shex
    assert_equal '2001:db8::/48 (1) tag 0x0009', e.to_s
  end

  def test_ng_prefix_length_wrong_on_purpose
    four_ways(Entry::Ng, { prefix: '2001:db8::/200', metric: 1 })
  end

  def test_ng_next_hop
    e = four_ways(Entry::NgNextHop, { next_hop: 'fe80::1' })
    assert_equal 0xff, e.encode.getbyte(19)
    four_ways(Entry::NgNextHop, { next_hop: 'fe80::1', must_be_zero: [1, 2] })
    assert_raise(ArgumentError) { Entry::NgNextHop.new(Entry::Ng.new(prefix: '::/0', metric: 1).encode) }
  end

  def test_ng_chooses_by_the_metric
    assert_instance_of Entry::NgNextHop, Entry.ng(Entry::NgNextHop.new(next_hop: 'fe80::1').encode)
    assert_instance_of Entry::Ng, Entry.ng(Entry::Ng.new(prefix: '::/0', metric: 16).encode)
  end

  def test_refuses_only_what_cannot_be_sent
    assert_raise(ArgumentError) { Entry::V2.new(prefix: '10.0.0.0/33') }
    assert_raise(ArgumentError) { Entry::V2.new(metric: 2**32) }
    assert_raise(ArgumentError) { Entry::Ng.new(metric: 256) }
    assert_raise(ArgumentError) { Entry::V2.new(prefix: '10.0.0.0/8', mask: '255.0.0.0') }
    assert_raise(ArgumentError) { Entry::V2.new(colour: 1) }
    assert_raise(ArgumentError) { Entry::V1.new("\x00" * 19) }
    assert_raise(ArgumentError) { Entry::V1.new(1) }
  end

  def test_does_not_consume_its_string
    octets = Entry::V2.new(prefix: '10.0.0.0/8').encode
    copy = octets.dup
    Entry::V2.new(octets)
    assert_equal copy, octets
  end

  # An entry read alone keeps the octets past its 20 and writes them
  # back, as ldp4r's objects do; a message hands each entry its 20 only.
  def test_an_entry_read_alone_keeps_the_octets_past_its_20
    kinds = [RIP::Entry::V1.new(address: '10.0.0.0', metric: 1), RIP::Entry::V2.new(prefix: '10.0.0.0/8', metric: 1),
             RIP::Entry::Ng.new(prefix: '2001:db8::/32', metric: 1), RIP::Entry::NgNextHop.new(next_hop: 'fe80::1')]
    kinds.each do |e|
      more = e.encode + "\xab\xcd".b
      alone = e.class.new(more)
      assert_equal more, alone.encode, e.class.name
      assert_equal "\xab\xcd".b, alone.to_hash[:extra]
      assert_equal more, e.class.new(alone.to_hash).encode
      assert_raise(ArgumentError) { e.class.new(e.encode.byteslice(0, 19)) }
    end
    m = RIP::Message.new(RIP::Message.new(command: :response, entries: [{ prefix: '10.0.0.0/8', metric: 1 }]).encode +
                         "\xab\xcd".b)
    assert_equal ['', "\xab\xcd".b], [m.entries[0].extra, m.extra]
  end
end
