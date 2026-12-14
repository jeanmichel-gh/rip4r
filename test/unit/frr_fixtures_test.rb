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
require_relative '../support/pcap'

# What FRR 10.7.1's ripd and ripngd sent each other on 2026-12-14, two
# routers on one Docker network, captured on its bridge: one case a file.
# test/fixtures/record-frr.sh records them. Every datagram reads and
# comes back the same, and passes Validation
# as the receiver would see it.
#
#   frr-v1      version 1, a /16 and a /24 redistributed
#   frr-v2      version 2, three routes
#   frr-text    version 2, the password "secret"
#   frr-md5     version 2, keyed MD5, Key ID 1, FRR's default length
#   frr-md5rfc  the same with "auth-length rfc", Key ID 7
#   frr-ripng   ripngd, two routes and the connected network
class FrrFixtures_Test < Test::Unit::TestCase
  include RIP

  DIR = File.expand_path('../fixtures', __dir__)

  def datagrams(name)
    Pcap.datagrams(File.join(DIR, "frr-#{name}.pcap"))
  end

  def messages(name)
    klass = name == 'ripng' ? Message::Ng : Message
    datagrams(name).map { [_1, klass.new(_1.payload)] }
  end

  def test_every_datagram_round_trips
    %w[v1 v2 text md5 md5rfc ripng].each do |name|
      list = messages(name)
      assert_operator list.size, :>=, 6, name
      list.each do |d, m|
        assert_equal d.payload, m.encode, "#{name}: #{m}"
        assert_equal m, m.class.new(m.to_hash), name
      end
    end
  end

  def test_each_starts_with_a_whole_table_request
    %w[v1 v2 text md5 md5rfc ripng].each do |name|
      d, m = messages(name).first
      assert m.whole_table?, name
      assert_equal 520, d.dport unless name == 'ripng'
    end
  end

  # FRR sends its requests without the authentication entry, even with
  # authentication configured.
  def test_frr_requests_carry_no_authentication
    %w[text md5 md5rfc].each do |name|
      requests = messages(name).map(&:last).select(&:request?)
      assert_not_empty requests
      requests.each { assert_nil _1.auth, name }
    end
  end

  def test_password
    m = messages('text').map(&:last).find(&:response?)
    assert_equal({ type: :password, password: 'secret' }, m.auth.to_hash)
  end

  # FRR's default length counts the trailer's four octets: 20 for a 16
  # octet MD5 digest. "auth-length rfc" sends the digest's 16. Each
  # sender's sequence numbers start at 0 and go up by one a message.
  def test_md5_auth_data_length
    { 'md5' => [1, 20], 'md5rfc' => [7, 16] }.each do |name, (key_id, length)|
      responses = messages(name).select { _2.response? }
      responses.each do |_, m|
        assert_equal [key_id, length, 16], [m.auth.key_id, m.auth.auth_data_length, m.auth.digest.bytesize]
        assert_equal 44, m.encode.byteslice(8, 2).unpack1('n')
        assert_nil m.auth.packet_length
      end
      by_sender = responses.group_by { _1.first.source }.transform_values { |l| l.map { _2.auth.sequence } }
      assert_equal({ '10.99.0.2' => [0, 1, 2], '10.99.0.3' => [0, 1, 2] }, by_sender, name)
    end
  end

  def test_rip1_entries
    m = messages('v1').map(&:last).find(&:response?)
    assert_equal 1, m.version
    assert_instance_of Entry::V1, m.entries[0]
    assert_equal ['10.99.11.0', '172.16.0.0'], m.entries.map(&:address)
  end

  def test_validation_finds_nothing
    { 'v2' => nil, 'text' => :password, 'md5' => :crypto, 'md5rfc' => :crypto }.each do |name, auth|
      messages(name).each do |d, m|
        next unless m.response?

        found = Validation.check(m, port: d.sport, source: d.source, connected: ['10.99.0.0/24'], own: ['10.99.0.1'],
                                    auth: auth, password: 'secret')
        assert_empty found.map(&:to_s), "#{name}: #{m}"
      end
    end
    messages('v1').each { |d, m| assert_empty Validation.check(m, port: d.sport, source: d.source) }
  end

  # RIPng: updates go to ff02::9 with hop limit 255; the response to a
  # request is unicast, and FRR sent it with 64, which RFC 2080 2.4.2
  # allows.
  def test_ripng_hop_limits
    list = messages('ripng')
    list.each do |d, m|
      multicast = d.destination == 'ff02::9'
      assert_equal 255, d.ttl, m.to_s if multicast
      next unless m.response?

      found = Validation.check(m, port: d.sport, source: d.source, hop_limit: d.ttl, multicast: multicast)
      assert_empty found.map(&:to_s)
    end
    assert(list.any? { |d, m| m.response? && d.destination != 'ff02::9' && d.ttl == 64 })
  end

  def test_tcpdump_lines
    _, m = messages('ripng').first
    assert_equal 'ripng-req dump', m.to_s
    _, m = messages('md5').find { _2.response? }
    assert_equal 'RIPv2, Response, length: 64', m.to_s
  end
end
