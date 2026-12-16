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
require 'rip4r'
require_relative '../to_hash_catalog'
require_relative '../../support/capture_check'

# to_capture on the codec: every message, entry and authentication entry
# of the catalog, each bit of it in one field whose value is what the
# octets hold.
class CodecCapture_Test < Test::Unit::TestCase
  include CaptureCheck

  # An authentication entry is read in its message, where the message
  # lays out its Packet Length and its trailer.
  def message_of(object)
    case object
    when RIP::Message then object
    when RIP::Auth::Base then RIP::Message.new(command: :response, auth: object, entries: [{ prefix: '10.1.0.0/16' }])
    end
  end

  def test_every_catalog_entry_has_its_bits_in_fields
    ToHashCatalog::ENTRIES.each do |klass, input|
      object = ToHashCatalog.build(klass, input)
      if (m = message_of(object))
        assert_capture_reads(m.encode, m.to_capture(42), 42)
      else
        assert_capture_reads(object.encode, object.to_capture(42), 42)
      end
    end
  end

  def test_a_message_names_its_parts
    m = RIP::Message.new(command: :response, auth: { type: :password, password: 'secret' },
                         entries: [{ prefix: '10.1.0.0/16', metric: 16, tag: 7 }], extra: "\x01\x02".b)
    c = m.to_capture
    assert_equal ['RIP', 'RIPv2, Response, length: 46'], c.values_at(:name, :show)
    assert_equal ['command', 'version', 'must be zero', 'Authentication', 'RIP-2 entry', 'extra'], c[:children].map { _1[:name] }
    auth = c[:children][3][:children]
    assert_equal [['authentication type', '2 simple password'], %w[password secret]],
                 auth.drop(1).map { _1.values_at(:name, :show) }
    entry = c[:children][4][:children].to_h { [_1[:name], _1[:show]] }
    assert_equal({ 'address family' => '2 IPv4', 'route tag' => '0x0007', 'address' => '10.1.0.0',
                   'subnet mask' => '255.255.0.0 (/16)', 'next hop' => '0.0.0.0 (the sender)', 'metric' => '16 infinity' },
                 entry)
  end

  # The trailer of a keyed digest follows the entries, and the entry's
  # Packet Length counts up to it (RFC 4822 2.1).
  def test_a_keyed_digest_and_its_trailer
    m = RIP::Message.new(command: :response, auth: { type: :crypto, key_id: 1, sequence: 7, digest: "\xab".b * 16 },
                         entries: [{ prefix: '10.1.0.0/16', metric: 2 }])
    c = m.to_capture
    assert_equal ['Authentication', 'RIP-2 entry', 'Authentication trailer'], c[:children].drop(3).map { _1[:name] }
    assert_match(/\AAuth header: Packet Len 44, Key-ID 1/, c[:children][3][:show])
    trailer = c[:children].last
    assert_equal [44, 20], trailer.values_at(:offset, :length)
    assert_equal 'ab' * 16, trailer[:children].last[:value]
  end

  def test_ripng
    m = RIP::Message::Ng.new(command: :response, entries: [{ next_hop: 'fe80::1' }, { prefix: '2001:db8::/48', metric: 1 }])
    c = m.to_capture
    assert_equal %w[RIPng RIPng\ next\ hop RIPng\ entry], [c[:name]] + c[:children].drop(3).map { _1[:name] }
    assert_equal [%w[next\ hop fe80::1], ['must be zero', nil], ['must be zero', nil], ['metric', '255 next hop']],
                 c[:children][3][:children].map { _1.values_at(:name, :show) }
  end
end
