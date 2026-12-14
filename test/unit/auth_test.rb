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
require 'rip/message'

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

  # Types are found through a registry (protocol-conventions.md, part
  # 1): the two RFC 2453 and RFC 4822 define, and Unknown for the rest.
  def test_the_types_come_from_a_registry
    assert_equal({ 2 => RIP::Auth::Password, 3 => RIP::Auth::Crypto }, RIP::Auth.by_type)
    assert_equal({ password: RIP::Auth::Password, crypto: RIP::Auth::Crypto }, RIP::Auth.by_key)
    assert_equal RIP::Auth::Unknown, RIP::Auth.class_for(9)
    assert_raise(ArgumentError) { RIP::Auth.class_for(:sha512) }
  end

  # A type registered later is read as its own class, from octets, a
  # Hash and inside a message.
  class Later < RIP::Auth::Unknown
  end

  def test_a_registered_type_is_read_as_its_class
    RIP::Auth.register(200, :later, Later)
    octets = RIP::Auth.new(type: 200, value: 'x'.b * 16).encode
    assert_instance_of Later, RIP::Auth.new(octets)
    assert_instance_of Later, RIP::Auth.new(type: 200, value: 'x'.b * 16)
    assert_equal Later, RIP::Auth.class_for(:later)
    m = RIP::Message.new(RIP::Message.new(command: :response, auth: octets, entries: []).encode)
    assert_instance_of Later, m.auth
  ensure
    RIP::Auth.by_type.delete(200)
    RIP::Auth.by_key.delete(:later)
  end

  # A length the codec works out must fit its field, or it raises; one
  # given is sent as given (as ldp4r). Before, both wrapped: a digest of
  # 300 octets went out with Auth Data Length 44.
  def test_a_worked_out_length_that_does_not_fit_raises
    long = RIP::Auth.new(type: :crypto, key_id: 1, digest: "\x11".b * 300)
    e = assert_raise(ArgumentError) { long.encode }
    assert_match(/auth data length 300 does not fit/, e.message)
    given = RIP::Auth.new(type: :crypto, key_id: 1, digest: "\x11".b * 300, auth_data_length: 20)
    assert_equal 20, RIP::Auth.new(given.encode).auth_data_length
    big = RIP::Message.new(command: :response, auth: { type: :crypto, key_id: 1, digest: "\x11".b * 16 },
                           entries: [{ prefix: '10.0.0.0/8', metric: 1 }] * 3300)
    assert_match(/packet length 66024 does not fit/, assert_raise(ArgumentError) { big.encode }.message)
    sent = RIP::Message.new(command: :response, auth: { type: :crypto, key_id: 1, packet_length: 9 }, entries: [])
    assert_equal 9, sent.encode.byteslice(8, 2).unpack1('n')
  end

  # Read alone, a password or unknown entry keeps the octets past its
  # 20 and writes them back; in a message they follow the entries, where
  # type 3's trailer goes.
  def test_an_auth_entry_read_alone_keeps_the_octets_past_its_20
    [RIP::Auth.new(type: :password, password: 'pw'), RIP::Auth.new(type: 9)].each do |a|
      more = a.encode + "\xab".b
      alone = RIP::Auth.new(more)
      assert_equal [more, "\xab".b], [alone.encode, alone.to_hash[:extra]], a.class.name
    end
    m = RIP::Message.new(command: :response, auth: { type: :password, password: 'pw', extra: "\xab".b },
                         entries: [{ prefix: '10.0.0.0/8', metric: 1 }])
    assert_equal "\xab".b, m.encode.byteslice(-1, 1)
    assert_raise(ArgumentError) { RIP::Auth.new(type: :crypto, extra: "\xab".b) }
  end

  def test_refuses_what_is_not_authentication
    assert_raise(ArgumentError) { Auth.new("\x00\x02" + "\x00" * 18) }
    assert_raise(ArgumentError) { Auth.new("\xff\xff\x00\x02") }
    assert_raise(ArgumentError) { Auth.new(type: :md5) }
    assert_raise(ArgumentError) { Auth.new(password: 'x') }
  end
end
