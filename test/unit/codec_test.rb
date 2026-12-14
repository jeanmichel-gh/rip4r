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
require 'rip/codec'

class Codec_Test < Test::Unit::TestCase
  C = RIP::Codec

  def test_int_refuses_only_what_does_not_fit
    assert_equal 16, C.int('metric', 16, C::U32)
    assert_equal C::U32, C.int('metric', C::U32, C::U32)
    assert_raise(ArgumentError) { C.int('metric', C::U32 + 1, C::U32) }
    assert_raise(ArgumentError) { C.int('metric', -1, C::U32) }
    assert_raise(ArgumentError) { C.int('metric', '1', C::U32) }
  end

  def test_masks_and_their_lengths
    assert_equal "\xff\xff\x00\x00".b, C.mask_octets(16)
    assert_equal "\x00\x00\x00\x00".b, C.mask_octets(0)
    assert_equal 32, C.mask_length("\xff\xff\xff\xff".b)
    assert_equal 0, C.mask_length("\x00\x00\x00\x00".b)
    assert_equal 25, C.mask_length("\xff\xff\xff\x80".b)
    assert_nil C.mask_length("\xff\x00\xff\x00".b)
  end

  def test_prefixes_keep_their_host_bits
    assert_equal ['10.1.1.1', 16], C.split_prefix('10.1.1.1/16')
    assert_raise(ArgumentError) { C.split_prefix('10.1.1.1') }
    assert_raise(ArgumentError) { C.split_prefix('10.1.1.1/x') }
  end

  def test_addresses_of_each_family
    assert_equal "\x0a\x00\x00\x01".b, C.ipv4_octets('10.0.0.1')
    assert_raise(ArgumentError) { C.ipv4_octets('fe80::1') }
    assert_raise(ArgumentError) { C.ipv6_octets('10.0.0.1') }
    assert_equal 'fe80::1', C.address_text(C.ipv6_octets('fe80::1'))
  end
end
