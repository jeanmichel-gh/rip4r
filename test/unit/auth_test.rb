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
require 'rip/auth'

class Auth_Test < Test::Unit::TestCase
  include RIP

  def four_ways(h)
    a = Auth.new(h)
    assert_equal a, Auth.new(a.encode)
    assert_equal a, Auth.new(a)
    assert_equal a, a.class.new(**h)
    assert_equal h, a.to_hash
    a
  end

  def test_password
    a = four_ways({ type: :password, password: 'secret' })
    assert_instance_of Auth::Password, a
    assert_equal 'ffff0002' + '736563726574' + '00' * 10, a.to_shex
    assert_equal 'Simple Text Authentication data: secret', a.to_s
    assert_equal '', a.trailer
  end

  def test_password_of_sixteen_octets_and_no_more
    four_ways({ type: :password, password: 'x' * 16 })
    assert_raise(ArgumentError) { Auth.new(type: :password, password: 'x' * 17) }
  end

  def test_crypto
    a = four_ways({ type: :crypto, key_id: 1, sequence: 7, digest: "\xab".b * 16 })
    assert_instance_of Auth::Crypto, a
    assert_equal 'ffff0003' + '0018' + '01' + '10' + '00000007' + '00' * 8, Codec.hex(a.entry)
    assert_equal "\xff\xff\x00\x01".b + ("\xab".b * 16), a.trailer
    assert_equal 16, a.auth_data_length
    assert_equal 'Auth header: Packet Len 24, Key-ID 1, Auth Data Len 16, SeqNo 7, MBZ 0, MBZ 0', a.to_s
  end

  def test_crypto_fields_wrong_on_purpose
    four_ways({ type: :crypto, key_id: 2, sequence: 0, digest: 'd', packet_length: 3, auth_data_length: 20,
                reserved: [1, 2] })
    a = four_ways({ type: :crypto, key_id: 2, sequence: 0, trailer: "\x01\x02".b })
    assert_equal '', a.digest
  end

  def test_crypto_packet_length_in_a_message
    a = Auth.new(type: :crypto, digest: 'd')
    assert_equal 64, a.entry(64).byteslice(4, 2).unpack1('n')
    b = Auth.new(type: :crypto, digest: 'd', packet_length: 30)
    assert_equal 30, b.entry(64).byteslice(4, 2).unpack1('n')
    assert_nil Auth.new(a.to_hash.merge(packet_length: 64)).computed(64).packet_length
    assert_equal 24, Auth.new(a.to_hash.merge(packet_length: 24)).computed(64).packet_length
  end

  def test_unknown_type_kept
    a = four_ways({ type: 9, value: (1..16).to_a.pack('C*') })
    assert_instance_of Auth::Unknown, a
  end

  def test_refuses_what_is_not_authentication
    assert_raise(ArgumentError) { Auth.new("\x00\x02" + "\x00" * 18) }
    assert_raise(ArgumentError) { Auth.new("\xff\xff\x00\x02") }
    assert_raise(ArgumentError) { Auth.new(type: :md5) }
    assert_raise(ArgumentError) { Auth.new(password: 'x') }
  end
end
