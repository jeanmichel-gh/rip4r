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
require_relative '../support/net'

# Keyed digests between Routers on one manual clock (RFC 4822; rip.md,
# step 6): what is sent, what is accepted, rollover, replays and
# expired keys. The time of day is the manual clock's, from T.
class Keys_Test < Test::Unit::TestCase
  include RIP

  T = Time.utc(2026, 12, 15)
  P = '10.7.0.0/16'
  MD5 = { key_id: 1, algorithm: :md5, key: 'secret' }.freeze

  def net(r_keys, p_keys = r_keys, timers: {})
    @n = Net.new(wall_start: T)
    @r = @n.router('R', { 'e1' => [:lan, '10.0.12.1/24', { keys: r_keys }] }, timers: timers)
    @p = @n.router('P', { 'e1' => [:lan, '10.0.12.2/24', { keys: p_keys }] }, timers: timers)
    @p.originate(P)
    @events = []
    @r.on_event { |t, d| @events << [@n.now, t, d] }
    @n
  end

  def findings = @events.select { _2 == :finding }.map { _3[:finding].name }
  def security = @events.select { _2 == :security }.map { [_1, _3] }
  def p_sent(from: 0) = @n.sent('P', from: from).map { _2.message }.select { _1.response? }

  def test_each_algorithm_carries_the_routes
    SecurityAssociation::ALGORITHMS.each do |name, (_, length)|
      net([{ key_id: 3, algorithm: name, key: 'k' * 16 }])
      @n.start
      @n.advance(31)
      assert_equal [2, '10.0.12.2'], @r.route(P)&.then { [_1.metric, _1.next_hop] }, name
      m = p_sent.last
      assert_equal [:crypto, 3, length], [m.auth.type, m.auth.key_id, m.auth.auth_data_length], name
      assert_empty findings, name
    end
  end

  # With a keyed digest a message holds no more routes than fit in 512
  # octets with its trailer (RFC 1058 3.1): FRR 10.7.1's ripd drops a
  # longer one, and sends 23 routes a message with MD5 itself. Regular
  # updates and the answer to a request for entries alike.
  def test_a_signed_message_fits_in_512_octets
    { md5: 23, sha1: 23, sha256: 22, sha384: 21, sha512: 21 }.each do |name, most|
      key = { key_id: 3, algorithm: name, key: 'k' * 16 }
      net([key])
      60.times { @p.originate("10.70.#{_1}.0/24") }
      @n.start
      @n.advance(31)
      assert_equal 61, @r.routes.count { _1.metric == 2 }, name
      sizes = p_sent.map { [_1.encode.bytesize, _1.entries.size] }
      assert_operator sizes.map(&:first).max, :<=, 512, name
      assert_equal most, sizes.map(&:last).max, name

      at = @n.now
      request = Message.new(command: :request, version: 2, auth: { type: :crypto },
                            entries: (0...30).map { { prefix: "10.70.#{_1}.0/24", metric: 16 } })
      octets = SecurityAssociation.new(**key).sign(request, sequence: 1000)
      @p.receive(Message.new(octets), interface: 'e1', source: '10.0.12.1', port: 520)
      answer = p_sent(from: at).map { [_1.encode.bytesize, _1.entries.size] }
      assert_equal [most, 30 - most], answer.map(&:last), name
      assert_operator answer.map(&:first).max, :<=, 512, name
    end
  end

  # Sequence numbers from 0, one more each message, per Key ID; each
  # message verifies with the key alone.
  def test_what_is_sent
    net([MD5])
    @n.start
    @n.advance(100)
    sent = @n.sent('P').map { _2.message }
    assert_equal (0...sent.size).to_a, sent.map { _1.auth.sequence }
    sa = SecurityAssociation.new(**MD5)
    assert(sent.all? { sa.verify(_1.encode) })
    refute(sent.any? { _1.encode.include?('secret') })
  end

  def test_a_wrong_key_and_an_unknown_key_id
    net([MD5], [MD5.merge(key: 'other')])
    @n.start
    @n.advance(31)
    assert_nil @r.route(P)
    assert_equal [:auth_failed], findings.uniq
    net([MD5], [MD5.merge(key_id: 2)])
    @n.start
    @n.advance(31)
    assert_nil @r.route(P)
    assert_equal [:key_id_unknown], findings.uniq
  end

  # 2.3.2 (6): while P's routes are in service, an older message of P's
  # is discarded, and one of sequence 0, a restarted P's first, too.
  # Once they expired, 0 and a higher number are accepted, a lower
  # non-zero one still not.
  def test_replays_and_lost_connectivity
    net([MD5], timers: { update: 5, timeout: 15, garbage: 10 })
    @n.start
    @n.advance(30)
    sa = SecurityAssociation.new(**MD5)
    last = p_sent.last.auth.sequence
    replay = ->(seq) { @r.receive(Message.new(sa.sign(p_sent.first, sequence: seq)), interface: 'e1', source: '10.0.12.2') }
    [last - 1, 0].each { replay.call(_1) }
    assert_equal %i[seq_decreasing seq_decreasing], findings
    @n.cut(:lan)
    @n.advance(16)
    assert_equal 16, @r.route(P).metric
    replay.call(last - 1)
    assert_equal 16, @r.route(P).metric, 'lower, not zero: still discarded'
    replay.call(0)
    assert_equal 2, @r.route(P).metric, 'zero, once lost'
    assert_equal %i[seq_decreasing seq_decreasing seq_decreasing], findings
    @n.cut(:lan)
    @n.advance(16)
    replay.call(last + 1)
    assert_equal 2, @r.route(P).metric, 'higher, once lost'
  end

  # 3.2: key 2 begins sending at 60 s while key 1 is accepted until
  # 200 s. The route never leaves R, the messages move from Key ID 1 to
  # 2 at 60 s, and 2's sequence numbers start at 0.
  def test_rollover_with_overlapping_lifetimes
    keys = [MD5.merge(send_until: T + 100, accept_until: T + 200),
            MD5.merge(key_id: 2, key: 'newer', send_from: T + 60, accept_from: T + 30)]
    net(keys)
    @n.start
    @n.advance(300)
    assert_equal [], @events.select { _2 != :finding && _3[:prefix] == P }.map { _2 } - [:add]
    assert_empty findings
    ids = @n.sent('P').map { |t, s| [t < 60 ? :before : :after, s.message.auth.key_id] }.uniq
    assert_equal [[:before, 1], [:after, 2]], ids
    assert_equal 0, @n.sent('P', from: 60).first[1].message.auth.sequence
    assert_empty security
  end

  # 5.1 (2): when the last key expires, R goes on with it, and says so
  # once; the route stays.
  def test_the_last_key_expires
    net([MD5.merge(send_until: T + 50, accept_until: T + 50)])
    @n.start
    @n.advance(200)
    assert_equal 2, @r.route(P).metric
    assert_empty findings
    said = security
    assert_equal 1, said.size
    assert_equal({ interface: 'e1', kind: :last_key_expired, key_id: 1 }, said[0][1])
    assert_operator said[0][0], :>=, 50
  end

  # Before any association begins, nothing is sent, and that is said.
  def test_no_key_yet
    net([MD5.merge(send_from: T + 1000)])
    @n.start
    @n.advance(100)
    assert_empty @n.sent('R')
    assert_operator @r.counters[:unsigned], :>=, 1
    assert_equal [{ interface: 'e1', kind: :no_key }], security.map { _2 }
  end

  # RIP-1 on an interface with keys is auth_missing: 5.2's "should be
  # ignored".
  def test_rip1_is_refused
    net([MD5])
    @r.receive(Message.new(command: :response, version: 1, entries: [{ address: '10.7.0.0', metric: 1 }]),
               interface: 'e1', source: '10.0.12.2')
    assert_equal [:auth_missing], findings
    assert_equal 1, @r.counters[:discarded]
  end

  def test_the_interface
    i = Router::Interface.new('e1', address: '10.0.12.1/24', keys: [MD5])
    assert_equal({ name: 'e1', address: '10.0.12.1/24', cost: 1, send: :rip2, receive: :both,
                   split_horizon: :poisoned_reverse, auth: :crypto, keys: [{ key_id: 1, algorithm: :md5 }] }, i.to_hash)
    assert_raise_message(/a password or keys, not both/) do
      Router::Interface.new('e1', address: '10.0.12.1/24', keys: [MD5], password: 'x')
    end
  end
end
