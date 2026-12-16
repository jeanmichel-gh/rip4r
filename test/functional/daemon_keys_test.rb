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
require 'json'
require 'rip4r'
require 'rip/daemon/core'

# Keyed digests in rip4rd (rip.md, step 6c): keys in the file, masked
# wherever they are shown, kept when the mask is sent back, changed in
# place by a commit, and the last key's expiry logged (RFC 4822 5.1).
class DaemonKeys_Test < Test::Unit::TestCase
  include RIP

  class Wire
    attr_reader :sent

    def initialize = @sent = []
    def deliver(octets, interface:, to:, port:) = @sent << [interface, to, port, RIP::Message.new(octets)]
  end

  T = Time.utc(2026, 12, 15)
  PEER = '10.0.12.2'
  KEYS = { '1' => { 'algorithm' => 'md5', 'key' => 'secret', 'send_until' => '2026-12-15T00:10:00Z',
                    'accept_until' => '2026-12-15T00:20:00Z' },
           '2' => { 'algorithm' => 'sha256', 'key' => 'newer', 'send_from' => '2026-12-15T00:05:00Z' } }.freeze
  FILE = { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'keys' => KEYS } } }.freeze

  def setup
    @s = Runtime::Scheduler.new(Runtime::ManualClock.new(wall_start: T))
    @wire = Wire.new
    @core = Daemon::Core.new(config: Daemon::Config.new(FILE), transport: @wire, scheduler: @s, random: Random.new(1))
    @core.start
    @c = @core.candidate
  end

  def sa(id) = SecurityAssociation.new(key_id: id, algorithm: id == 1 ? :md5 : :sha256, key: id == 1 ? 'secret' : 'newer')

  def hear(id, sequence, prefix: '10.9.0.0/16')
    m = Message.new(command: :response, entries: [{ prefix: prefix, metric: 1 }])
    @core.receive(sa(id).sign(m, sequence: sequence), interface: 'eth1', source: PEER)
    @s.run_due
  end

  def route(prefix) = @core.routes.find { _1[:prefix] == prefix }
  def load(*lines) = @c.load('lines' => lines)

  def test_the_file_gives_the_interface_its_keys
    keys = @core.router.interfaces['eth1'].keys
    assert_equal [1, 2], keys.map(&:key_id)
    assert_equal [T + 600, T + 300], [keys.to_a[0].send_until, keys.to_a[1].send_from]
    sent = @wire.sent.first[3]
    assert_equal [:crypto, 1, 16], [sent.auth.type, sent.auth.key_id, sent.auth.auth_data_length]
    assert sa(1).verify(sent.encode)
  end

  # rip4rd masks its secrets itself, so none leaves the read API:
  # show.configuration, its set lines, show.interfaces.
  def test_each_key_is_masked_where_it_is_shown
    shown = @core.configuration({})
    assert_equal %w[redacted redacted], shown[:interfaces]['eth1'][:keys].values.map { _1['key'] }
    assert_equal '2026-12-15T00:10:00Z', shown[:interfaces]['eth1'][:keys]['1']['send_until']
    set = @core.configuration('format' => 'set')
    assert_include set.lines, "set interfaces eth1 keys 1 key redacted\n"
    assert_include set.lines, "set interfaces eth1 keys 2 algorithm sha256\n"
    seen = JSON.generate([shown, set, @core.interfaces])
    assert_not_include seen, 'secret'
    assert_not_include seen, 'newer'
    assert_equal [{ key_id: 1, algorithm: :md5 }, { key_id: 2, algorithm: :sha256 }],
                 @core.interfaces.first[:keys].map { _1.slice(:key_id, :algorithm) }
  end

  def test_the_mask_sent_back_keeps_the_key
    lines = @core.configuration('format' => 'set').lines.map(&:chomp)
    assert_equal({ errors: [] }, @c.replace('lines' => lines))
    assert_equal [], @c.compare({})
    assert_equal({ errors: ['interface eth1 key 3: redacted is the mask, and eth1 has no key 3 to keep'] },
                 load('set interfaces eth1 keys 3 algorithm md5', 'set interfaces eth1 keys 3 key redacted'))
  end

  # RFC 4822 3.1: keys change without the interface going down. The
  # routes stay, and the sequence numbers go on.
  def test_a_commit_of_keys_alone_changes_them_in_place
    hear(1, 7)
    assert_equal 2, route('10.9.0.0/16')[:metric]
    load('set interfaces eth1 keys 3 algorithm sha1', 'set interfaces eth1 keys 3 key third')
    assert_equal ['set interfaces eth1 keys 3 algorithm sha1', 'set interfaces eth1 keys 3 key redacted'], @c.compare({})
    answer = @c.commit({})
    assert answer[:ok], answer.inspect
    assert_empty answer[:warnings]
    assert_equal [1, 2, 3], @core.router.interfaces['eth1'].keys.map(&:key_id)
    assert_equal 2, route('10.9.0.0/16')&.dig(:metric), 'the route stays'
    hear(1, 6, prefix: '10.8.0.0/16')
    assert_nil route('10.8.0.0/16'), 'the last sequence number is kept: 6 after 7 is refused'
  end

  def test_keys_the_file_refuses
    bad = lambda do |keys|
      Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'keys' => keys } })
      nil
    rescue Daemon::Config::Error => e
      e.message
    end
    assert_match(/a mapping of Key IDs/, bad.call([]))
    assert_match(/needs a key/, bad.call('1' => { 'algorithm' => 'md5' }))
    assert_match(/key 1: .*md4/, bad.call('1' => { 'algorithm' => 'md4', 'key' => 'k' }))
    assert_match(/key 1: .*16 octets/, bad.call('1' => { 'algorithm' => 'md5', 'key' => 'k' * 17 }))
    assert_match(/key 1 send_from "tomorrow" is not a time/, bad.call('1' => { 'algorithm' => 'md5', 'key' => 'k', 'send_from' => 'tomorrow' }))
    assert_match(/interface eth1 key 1: unknown lifetime/, bad.call('1' => { 'algorithm' => 'md5', 'key' => 'k', 'lifetime' => 1 }))
    assert_match(/password or keys/, (begin
      Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'password' => 'p', 'keys' => { '1' => { 'algorithm' => 'md5', 'key' => 'k' } } } })
    rescue Daemon::Config::Error, ArgumentError => e
      e.message
    end))
  end

  # 5.1 (2): the last key past its lifetime is logged, once, as a
  # security event with the interface and Key ID.
  def test_the_last_key_expired_is_logged
    keys = { '1' => KEYS['1'], '2' => KEYS['2'].merge('send_until' => '2026-12-15T00:30:00Z') }
    @core.reconfigure(Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'keys' => keys } }))
    @s.advance(60 * 60)
    said = @core.events.since(0).select { _1.kind == :security }
    assert_equal 1, said.size
    assert_equal [:warn, { interface: 'eth1', kind: :last_key_expired, key_id: 2 }], [said[0].level, said[0].data]
    assert_match(/the last key of eth1, Key ID 2, expired/, said[0].message)
    assert_operator said[0].time, :>=, T + 30 * 60
  end
end
