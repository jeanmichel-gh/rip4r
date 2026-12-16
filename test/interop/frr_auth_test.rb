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
require_relative '../../rip4r'
require_relative '../support/rip4rd_lab'

# Authentication on the wire against FRR's ripd, both ways (routescope
# docs/design/rip.md, step 6; protocol-conventions.md amendment 1, stage
# 1): a simple password (RFC 2453 5.2) and keyed MD5 (RFC 4822 2.4),
# FRR's two kinds. FRR 10.7.1 has no HMAC-SHA, so those stay on our own
# fixtures, unverified against another router.
#
#   us eth1 10.0.12.1 --- 10.0.12.2 eth1 frr ext0 198.51.100.1/24
#
# Each side has 60 routes more, so the messages are full: FRR sends 23
# routes a message with MD5 and drops one longer than 512 octets.
#
# Root and FRR: see test/support/frr_rip.rb.
class FrrAuth_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting

  ROUTES = 60
  OURS = (0...ROUTES).map { "10.70.#{_1}.0/24" }.freeze
  THEIRS = (0...ROUTES).map { "10.80.#{_1}.0/24" }.freeze
  PASSWORD = ['ip rip authentication mode text', 'ip rip authentication string secret'].freeze
  KEY_CHAIN = ['key chain k', 'key 7', 'key-string secret'].freeze

  def setup
    Rip4rdLab.need(self, frr: true)
  end

  def teardown
    @lab&.stop
  end

  # rip4rd with eth1's options, FRR with its interface lines. FRR's
  # routes are addresses on ext0, its connected networks. As kernel
  # routes redistributed, FRR once held none of them, and withdrew and
  # sent again ext0's own network, as if ext0 had gone down and up
  # (run 49763156609); an address comes back with its interface.
  def start(us, frr_interface, frr_global = [])
    @lab = Rip4rdLab.new('rip4r-a').namespaces('us', 'frr')
    @lab.link('us', 'eth1', '10.0.12.1/24', 'frr', 'eth1', '10.0.12.2/24')
    @lab.ip('frr', 'link add ext0 type dummy')
    @lab.ip('frr', 'addr add 198.51.100.1/24 dev ext0')
    @lab.ip('frr', 'link set ext0 up')
    THEIRS.each { @lab.ip('frr', "addr add #{_1.sub('.0/', '.1/')} dev ext0") }
    @lab.rip4rd('us', { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' }.merge(us) },
                        'redistribute' => OURS.map { { 'prefix' => _1 } } })
    @lab.frr('frr', [*frr_global, 'interface eth1', *frr_interface,
                     'router rip', 'network eth1', 'network ext0', 'passive-interface ext0',
                     'timers basic 5 15 10'])
  end

  def frr_routes = OURS.count { @lab.frr_route('frr', _1) }
  def us_routes = (@lab.call('us', 'show.routes') || []).count { _1['from'] == '10.0.12.2' && _1['metric'] < 16 }
  def ours_bad = @lab.call('us', 'show.neighbors')&.find { _1['address'] == '10.0.12.2' }&.fetch('bad_messages') || {}

  # FRR's BadPackets for a source, in `show ip rip status`.
  def frr_bad(from) = @lab.vtysh('frr', 'show ip rip status')[/^\s+#{Regexp.escape(from)}\s+(\d+)/, 1].to_i

  def frr_messages = @lab.call('us', 'show.neighbors')&.find { _1['address'] == '10.0.12.2' }&.fetch('messages').to_i

  # FRR 10.7.1 sends its request at start with no authentication entry,
  # on an interface with authentication too (ripd.c, rip_request_send),
  # and rip4rd discards it, as RFC 2453 5.2 asks: auth_missing, once.
  # FRR's regular updates, two more of them, are never refused.
  def assert_both_learn
    eventually(30, "FRR learning our #{ROUTES} routes") { frr_routes == ROUTES }
    eventually(30, "us learning FRR's #{ROUTES + 1} routes") { us_routes == ROUTES + 1 }
    bad = ours_bad
    assert_empty bad.keys - ['auth_missing'], bad.inspect
    heard = frr_messages
    eventually(20, 'two more updates from FRR') { frr_messages >= heard + 2 }
    assert_equal bad, ours_bad
    assert_equal 0, frr_bad('10.0.12.1'), @lab.vtysh('frr', 'show ip rip status')
  end

  def assert_both_refuse(finding)
    eventually(20, 'FRR counting our messages as bad') { frr_bad('10.0.12.1') >= 2 }
    eventually(20, "us refusing FRR's: #{finding}") { ours_bad[finding].to_i >= 2 }
    assert_equal 0, frr_routes
    assert_equal 0, us_routes
  end

  def test_a_password_both_ways
    start({ 'password' => 'secret' }, PASSWORD)
    assert_both_learn
  end

  def test_a_wrong_password_both_ways
    start({ 'password' => 'other' }, PASSWORD)
    assert_both_refuse('auth_failed')
  end

  # FRR's default puts 20 in the Authentication Data Length, the digest
  # and the trailer's four octets, where RFC 4822 2.4 has 16; it reads
  # either, and so does rip4rd. Key ID 7, not 1.
  def test_md5_both_ways
    start({ 'keys' => { '7' => { 'algorithm' => 'md5', 'key' => 'secret' } } },
          ['ip rip authentication mode md5', 'ip rip authentication key-chain k'], KEY_CHAIN)
    assert_both_learn
  end

  def test_md5_with_rfc_length_both_ways
    start({ 'keys' => { '7' => { 'algorithm' => 'md5', 'key' => 'secret' } } },
          ['ip rip authentication mode md5 auth-length rfc', 'ip rip authentication key-chain k'], KEY_CHAIN)
    assert_both_learn
  end

  def test_a_wrong_md5_key_both_ways
    start({ 'keys' => { '7' => { 'algorithm' => 'md5', 'key' => 'other' } } },
          ['ip rip authentication mode md5', 'ip rip authentication key-chain k'], KEY_CHAIN)
    assert_both_refuse('auth_failed')
  end

  # Each side has only a Key ID the other does not: 8 here, 7 in FRR.
  def test_an_unknown_key_id_both_ways
    start({ 'keys' => { '8' => { 'algorithm' => 'md5', 'key' => 'secret' } } },
          ['ip rip authentication mode md5', 'ip rip authentication key-chain k'], KEY_CHAIN)
    assert_both_refuse('key_id_unknown')
  end
end
