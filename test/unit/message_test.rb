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
require 'rip/message'

class Message_Test < Test::Unit::TestCase
  include RIP

  def four_ways(klass, h)
    m = klass.new(h)
    assert_equal m, klass.new(**h)
    assert_equal m, klass.new(m.encode)
    assert_equal m, klass.new(m)
    assert_equal h, m.to_hash
    assert_equal h, klass.new(m.encode).to_hash
    m
  end

  def test_rip2_response
    m = four_ways(Message, { command: :response, version: 2,
                             entries: [{ prefix: '10.1.0.0/16', metric: 2 }, { prefix: '10.2.0.0/16', metric: 16 }] })
    assert_equal 44, m.encode.bytesize
    assert_equal '02020000', Codec.hex(m.encode.byteslice(0, 4))
    assert_equal 'RIPv2, Response, length: 44', m.to_s
    assert m.response?
    assert_instance_of Entry::V2, m.entries[0]
  end

  def test_rip1_holds_v1_entries
    m = four_ways(Message, { command: :response, version: 1, entries: [{ address: '10.1.0.0', metric: 2 }] })
    assert_instance_of Entry::V1, m.entries[0]
    assert_instance_of Entry::V1, Message.new(command: :request, version: 0, entries: [{ metric: 17 }]).entries[0]
  end

  def test_whole_table_request
    m = four_ways(Message, { command: :request, version: 2, entries: [{ prefix: '0.0.0.0/0', metric: 16, afi: 0 }] })
    assert m.whole_table?
    assert_equal '0102000000000000000000000000000000000000' + '00000010', m.to_shex
    two = Message.new(command: :request, entries: [{ afi: 0, metric: 16 }, { afi: 0, metric: 16 }])
    assert_false two.whole_table?
    # Erratum 3437: the authentication entry is not counted.
    assert Message.new(command: :request, auth: { type: :password, password: 'x' },
                       entries: [{ afi: 0, metric: 16 }]).whole_table?
  end

  def test_password_first
    m = four_ways(Message, { command: :response, version: 2, auth: { type: :password, password: 'secret' },
                             entries: [{ prefix: '10.1.1.0/24', metric: 1 }] })
    assert_equal 'ffff0002', Codec.hex(m.encode.byteslice(4, 4))
    assert_equal 1, m.entries.size
  end

  def test_crypto_packet_length_and_trailer
    m = four_ways(Message, { command: :response, version: 2,
                             auth: { type: :crypto, key_id: 1, sequence: 3, digest: "\x11".b * 16 },
                             entries: [{ prefix: '10.1.1.0/24', metric: 1 }] })
    octets = m.encode
    assert_equal 64, octets.bytesize
    assert_equal 44, octets.byteslice(8, 2).unpack1('n')
    assert_equal 'ffff0001' + '11' * 16, Codec.hex(octets.byteslice(44..))
  end

  def test_crypto_packet_length_that_lies_is_kept
    long = Message.new(command: :response, auth: { type: :crypto, digest: 'd', packet_length: 200 },
                       entries: [{ prefix: '10.1.1.0/24', metric: 1 }])
    back = Message.new(long.encode)
    assert_equal long.encode, back.encode
    assert_equal 200, back.auth.packet_length
    # Short: the entries after it are read as the trailer, and sent back.
    short = Message.new(command: :response, auth: { type: :crypto, digest: 'd', packet_length: 24 },
                        entries: [{ prefix: '10.1.1.0/24', metric: 1 }])
    back = Message.new(short.encode)
    assert_equal short.encode, back.encode
    assert_empty back.entries
  end

  def test_auth_only_first_and_only_from_version_2
    later = Message.new(command: :response, entries: [{ prefix: '10.1.1.0/24' }, { afi: 0xffff }])
    assert_nil Message.new(later.encode).auth
    v1 = Message.new(command: :response, version: 1, entries: [{ afi: 0xffff, must_be_zero: [2, 0, 0] }])
    assert_nil Message.new(v1.encode).auth
  end

  def test_unknown_command_and_extra_octets_kept
    four_ways(Message, { command: 9, version: 2, entries: [], extra: "\x01\x02".b })
    m = four_ways(Message, { command: :response, version: 3, entries: [], must_be_zero: 0xbeef })
    assert_equal 'RIPv3, Response, length: 4', m.to_s
    assert_equal 'RIPv2, command 9, length: 4', Message.new(command: 9).to_s
  end

  def test_more_than_25_entries_built
    m = Message.new(command: :response, entries: Array.new(30) { { prefix: "10.#{_1}.0.0/16" } })
    assert_equal 30, Message.new(m.encode).entries.size
  end

  def test_ripng
    m = four_ways(Message::Ng, { command: :response, version: 1,
                                 entries: [{ next_hop: 'fe80::1' }, { prefix: '2001:db8::/48', metric: 1 }] })
    assert_instance_of Entry::NgNextHop, m.entries[0]
    assert_instance_of Entry::Ng, m.entries[1]
    assert_equal 'ripng-resp 2: next hop fe80::1 2001:db8::/48 (1)', m.to_s
    assert_raise(ArgumentError) { Message::Ng.new(auth: { type: :password }) }
  end

  def test_ripng_whole_table_request
    m = Message::Ng.new(command: :request, entries: [{ prefix: '::/0', metric: 16 }])
    assert m.whole_table?
    assert_equal 'ripng-req dump', m.to_s
    assert_false Message::Ng.new(command: :request, entries: [{ prefix: '::/0', metric: 15 }]).whole_table?
  end

  def test_a_ripng_message_is_not_a_rip_message
    assert_raise(ArgumentError) { Message.new(Message::Ng.new) }
  end

  def test_refuses_only_what_cannot_be_sent
    assert_raise(ArgumentError) { Message.new("\x02\x02\x00") }
    assert_raise(ArgumentError) { Message.new(command: 256) }
    assert_raise(ArgumentError) { Message.new(colour: 1) }
  end
end
