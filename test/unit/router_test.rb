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

# A random source that always answers the same: the middle of the
# update jitter, and the longest triggered hold, 5 s.
class FixedRandom
  def rand(range = nil)
    range ? range.end : 0.5
  end
end

# RIP::Router, RFC 2453 3.8 to 3.10, one router on a manual clock.
# Each test names the rule of routescope docs/design/rip.md it holds.
class Router_Test < Test::Unit::TestCase
  A = '10.0.12.2'
  B = '10.0.12.5'
  C = '10.0.12.3'

  def setup
    build
  end

  def build(random: Random.new(7), plain: false, **options)
    @s = RIP::Runtime::Scheduler.new(RIP::Runtime::ManualClock.new)
    @r = RIP::Router.new(scheduler: @s, random: random, **options)
    @sent = []
    @events = []
    @r.on_send { @sent << [@s.now, _1] }
    @r.on_event { |type, data| @events << [@s.now, type, data] }
    return if plain

    @r.add_interface('e1', address: '10.0.12.1/24')
    @r.add_interface('e2', address: '10.0.13.1/24')
  end

  def hear(entries, from: A, iface: 'e1', version: 2, port: 520, **fields)
    m = RIP::Message.new(command: :response, version: version, entries: entries, **fields)
    @r.receive(RIP::Message.new(m.encode), interface: iface, source: from, port: port)
    @s.run_due
  end

  def at(time)
    @s.run_until(time)
  end

  def route(prefix)
    @r.route(prefix)&.to_hash
  end

  def kinds(prefix)
    @events.select { |_, _, d| d.is_a?(Hash) && d[:prefix] == prefix }.map { |t, type, _| [t, type] }
  end

  # What was sent on an interface from a time on, as {prefix => metric}
  # per message.
  def tables(iface, from: 0)
    @sent.select { |t, s| t >= from && s.interface == iface && s.message.response? }
         .map { |_, s| s.message.entries.to_h { |e| [e.respond_to?(:prefix) ? e.prefix : e.address, e.metric] } }
  end

  # --- the table and its timers (3.8, 3.9.2) ---

  def test_a_connected_network_has_the_cost_of_its_interface
    @r.add_interface('e3', address: '10.0.14.1/24', cost: 3)
    assert_equal({ prefix: '10.0.14.0/24', metric: 3, kind: :connected, interface: 'e3', changed: true },
                 route('10.0.14.0/24'))
  end

  def test_a_route_is_learned_with_the_cost_added_and_the_sender_as_next_hop
    hear([{ prefix: '10.9.0.0/16', metric: 2, tag: 7 }])
    assert_equal({ prefix: '10.9.0.0/16', metric: 3, kind: :rip, next_hop: A, interface: 'e1', from: A, tag: 7,
                   changed: true, timeout: 180.0 }, route('10.9.0.0/16'))
    assert_equal [[0.0, :add]], kinds('10.9.0.0/16')
  end

  def test_the_metric_stops_at_infinity_and_an_unknown_route_at_16_is_not_added
    hear([{ prefix: '10.9.0.0/16', metric: 16 }, { prefix: '10.8.0.0/16', metric: 15 }])
    assert_nil route('10.9.0.0/16')
    assert_nil route('10.8.0.0/16'), '15 + 1 is 16'
  end

  def test_a_route_times_out_after_180_s_and_goes_120_s_later
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    at(179.9)
    assert_equal 2, route('10.9.0.0/16')[:metric]
    at(180.0)
    assert_equal 16, route('10.9.0.0/16')[:metric]
    assert_equal 300.0, route('10.9.0.0/16')[:garbage]
    at(299.9)
    refute_nil route('10.9.0.0/16')
    at(300.0)
    assert_nil route('10.9.0.0/16')
    assert_equal [[0.0, :add], [180.0, :down], [300.0, :gone]], kinds('10.9.0.0/16')
  end

  def test_until_it_goes_a_dead_route_is_sent_with_metric_16
    @r.start
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    at(181)
    assert_equal 16, tables('e2', from: 180).last['10.9.0.0/16']
  end

  def test_an_update_from_the_same_router_refreshes_the_timeout
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    at(100)
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    assert_equal 280.0, route('10.9.0.0/16')[:timeout]
  end

  def test_the_same_router_is_believed_when_its_metric_grows
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    hear([{ prefix: '10.9.0.0/16', metric: 4 }])
    assert_equal 5, route('10.9.0.0/16')[:metric]
    assert_equal [[0.0, :add], [0.0, :change]], kinds('10.9.0.0/16')
  end

  def test_another_router_wins_only_with_a_lower_metric
    hear([{ prefix: '10.9.0.0/16', metric: 3 }])
    hear([{ prefix: '10.9.0.0/16', metric: 5 }], from: C)
    assert_equal A, route('10.9.0.0/16')[:from]
    hear([{ prefix: '10.9.0.0/16', metric: 2 }], from: C)
    assert_equal [3, C], route('10.9.0.0/16').values_at(:metric, :from)
  end

  def test_a_new_route_during_garbage_collection_replaces_it_and_clears_the_timer
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    at(10)
    hear([{ prefix: '10.9.0.0/16', metric: 16 }])
    at(20)
    hear([{ prefix: '10.9.0.0/16', metric: 4 }], from: C)
    h = route('10.9.0.0/16')
    assert_equal [5, C, nil, 200.0], h.values_at(:metric, :from, :garbage, :timeout)
    at(400)
    assert_equal [[0.0, :add], [10.0, :down], [20.0, :add], [200.0, :down], [320.0, :gone]], kinds('10.9.0.0/16')
  end

  # --- the advertiser is not the next hop (rip.md) ---

  def test_a_route_through_another_router_belongs_to_its_advertiser
    hear([{ prefix: '10.9.0.0/16', metric: 1, next_hop: B }])
    assert_equal [B, A], route('10.9.0.0/16').values_at(:next_hop, :from)
  end

  def test_the_advertisers_poison_deletes_it_while_the_next_hop_still_talks
    hear([{ prefix: '10.9.0.0/16', metric: 1, next_hop: B }])
    at(50)
    hear([{ prefix: '10.7.0.0/16', metric: 1 }], from: B)
    hear([{ prefix: '10.9.0.0/16', metric: 16, next_hop: B }])
    at(60)
    hear([{ prefix: '10.7.0.0/16', metric: 1 }], from: B)
    assert_equal [16, 170.0], route('10.9.0.0/16').values_at(:metric, :garbage)
    assert_equal [[0.0, :add], [50.0, :down]], kinds('10.9.0.0/16')
  end

  def test_a_losing_update_from_another_router_leaves_the_timer
    hear([{ prefix: '10.9.0.0/16', metric: 1, next_hop: B }])
    at(50)
    hear([{ prefix: '10.9.0.0/16', metric: 5 }], from: C)
    hear([{ prefix: '10.9.0.0/16', metric: 1 }], from: B)
    assert_equal [A, 180.0], route('10.9.0.0/16').values_at(:from, :timeout)
  end

  def test_repeated_poison_from_the_advertiser_does_not_move_the_deadline
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    at(50)
    hear([{ prefix: '10.9.0.0/16', metric: 16 }])
    [60, 90, 160].each do |t|
      at(t)
      hear([{ prefix: '10.9.0.0/16', metric: 16 }])
      assert_equal 170.0, route('10.9.0.0/16')[:garbage]
    end
    at(170)
    assert_nil route('10.9.0.0/16')
    assert_equal 1, kinds('10.9.0.0/16').count { _2 == :down }
  end

  # --- the halfway heuristic (3.9.2) ---

  def test_an_equal_metric_wins_once_the_route_is_halfway_to_its_timeout
    hear([{ prefix: '10.9.0.0/16', metric: 2 }])
    at(89)
    hear([{ prefix: '10.9.0.0/16', metric: 2 }], from: C)
    assert_equal A, route('10.9.0.0/16')[:from]
    at(90)
    hear([{ prefix: '10.9.0.0/16', metric: 2 }], from: C)
    assert_equal [C, 270.0], route('10.9.0.0/16').values_at(:from, :timeout)
    assert_equal 1, @r.counters[:halfway]
  end

  def test_the_halfway_heuristic_can_be_turned_off
    build(halfway: false)
    hear([{ prefix: '10.9.0.0/16', metric: 2 }])
    at(150)
    hear([{ prefix: '10.9.0.0/16', metric: 2 }], from: C)
    assert_equal A, route('10.9.0.0/16')[:from]
  end

  # --- routes RIP does not learn ---

  def test_a_learned_route_never_replaces_a_local_one
    @r.originate('10.9.0.0/16', metric: 5)
    hear([{ prefix: '10.9.0.0/16', metric: 1 }, { prefix: '10.0.13.0/24', metric: 1 }])
    assert_equal [:static, 5], route('10.9.0.0/16').values_at(:kind, :metric)
    assert_equal :connected, route('10.0.13.0/24')[:kind]
  end

  # Once a local route is withdrawn, or its interface goes down, it is
  # in deletion at metric 16 and no longer ours: a lower metric from
  # another router replaces it (3.9.2), at once, not after the 120 s of
  # garbage collection. Before, a learned route was refused until the
  # local one was gone, so R waited 120 s for a path X offered.
  def test_a_withdrawn_local_route_is_replaced_by_a_learned_one
    @r.start
    @r.originate('10.9.0.0/16', metric: 5)
    @r.add_interface('e3', address: '10.0.14.1/24')
    at(10)
    @r.withdraw('10.9.0.0/16')
    @r.interface_down('e3')
    at(11)
    hear([{ prefix: '10.9.0.0/16', metric: 2 }, { prefix: '10.0.14.0/24', metric: 1 }])
    assert_equal({ prefix: '10.9.0.0/16', metric: 3, kind: :rip, next_hop: A, interface: 'e1', from: A,
                   changed: true, timeout: 191.0 }, route('10.9.0.0/16'))
    assert_equal [:rip, 2, A], route('10.0.14.0/24').values_at(:kind, :metric, :from)
    assert_equal [[0.0, :add], [10.0, :down], [11.0, :add]], kinds('10.9.0.0/16')
    at(150)
    assert_equal 3, route('10.9.0.0/16')&.fetch(:metric), 'the withdrawn route\'s collection, due at 130, was cancelled'
  end

  # clear.routes (rip.md, "The daemon"): every learned route starts its
  # deletion, so the neighbors hear it go, and a request on every
  # interface asks for the tables again (3.9.1). The answers bring the
  # routes back at once, since a route in deletion takes any lower
  # metric. Local routes stay as they are.
  # An interface that comes after start, as one rip4rd finds late: it
  # asks its neighbors for their tables (3.9.1), as the first ones did at
  # start, and its network goes out in a triggered update.
  def test_an_interface_added_after_start_asks_for_the_tables
    @r.start
    at(10)
    sent = @sent.size
    @r.add_interface('e3', address: '10.0.14.1/24')
    @s.run_due
    requests = @sent[sent..].map(&:last).select { _1.message.request? }
    assert_equal ['e3'], requests.map(&:interface)
    assert requests.first.message.whole_table?
    updates = @sent[sent..].map(&:last).select { _1.message.response? }
    # e3 too: split horizon spares a connected network.
    assert_equal %w[e1 e2 e3], updates.map(&:interface).sort
    assert updates.all? { |u| u.message.entries.map { _1.to_hash[:prefix] } == ['10.0.14.0/24'] }
  end

  def test_clear_drops_learned_routes_and_asks_again
    @r.start
    @r.originate('10.8.0.0/16', metric: 2)
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    at(10)
    sent = @sent.size
    @r.clear
    @s.run_due
    assert_equal [16, :rip], route('10.9.0.0/16').values_at(:metric, :kind)
    assert_equal [2, :static], route('10.8.0.0/16').values_at(:metric, :kind)
    requests = @sent[sent..].map(&:last).select { _1.message.request? }
    assert_equal %w[e1 e2], requests.map(&:interface)
    assert requests.all? { _1.message.whole_table? }
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    assert_equal 2, route('10.9.0.0/16')[:metric]
    assert_equal [[0.0, :add], [10.0, :down], [10.0, :add]], kinds('10.9.0.0/16')
  end

  def test_a_withdrawn_static_route_is_sent_with_16_then_goes
    @r.start
    @r.originate('10.9.0.0/16', metric: 4, tag: 9)
    at(10)
    assert_equal 4, tables('e1').last['10.9.0.0/16']
    @r.withdraw('10.9.0.0/16')
    at(10)
    assert_equal 16, tables('e1', from: 10).last['10.9.0.0/16']
    at(130)
    assert_nil route('10.9.0.0/16')
  end

  def test_a_route_in_deletion_keeps_its_deadline_whatever_asks_again
    hear([{ prefix: '10.9.0.0/16', metric: 1, tag: 1 }])
    at(50)
    hear([{ prefix: '10.9.0.0/16', metric: 16, tag: 1 }])
    at(60)
    hear([{ prefix: '10.9.0.0/16', metric: 16, tag: 2 }])
    at(70)
    @r.interface_down('e1')
    assert_equal 170.0, route('10.9.0.0/16')[:garbage]
    assert_equal 1, kinds('10.9.0.0/16').count { _2 == :down }
  end

  def test_a_down_interface_takes_its_network_and_its_routes
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    @r.interface_down('e1')
    assert_equal 16, route('10.9.0.0/16')[:metric]
    assert_equal 16, route('10.0.12.0/24')[:metric]
    assert_equal [[0.0, :add], [0.0, :down]], kinds('10.0.12.0/24')
  end

  # :down says why, one of REASONS: each test below is one place a
  # deletion starts.
  def reason(prefix)
    @events.filter_map { |_, type, d| d[:reason] if type == :down && d[:prefix] == prefix }
  end

  def test_down_says_the_timeout
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    at(180)
    assert_equal [:timeout], reason('10.9.0.0/16')
  end

  def test_down_says_unreachable_and_a_later_cause_does_not_change_it
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    hear([{ prefix: '10.9.0.0/16', metric: 16 }])
    @r.interface_down('e1')
    assert_equal [:unreachable], reason('10.9.0.0/16')
  end

  def test_down_says_the_interface
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    @r.interface_down('e1')
    assert_equal [:interface_down], reason('10.9.0.0/16')
    assert_equal [:interface_down], reason('10.0.12.0/24')
  end

  def test_down_says_withdrawn_and_cleared
    @r.originate('10.7.0.0/16')
    @r.withdraw('10.7.0.0/16')
    assert_equal [:withdrawn], reason('10.7.0.0/16')
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    @r.clear
    assert_equal [:cleared], reason('10.9.0.0/16')
  end

  def test_only_down_has_a_reason_and_each_is_in_reasons
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    at(300)
    with = @events.select { |_, _, d| d.is_a?(Hash) && d.key?(:reason) }
    assert_equal [:down], with.map { _2 }.uniq
    assert_empty with.map { _3[:reason] } - RIP::Router::REASONS
  end

  def test_rows_give_the_running_timer_and_its_seconds_left
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    at(50)
    row = -> { @r.rows.find { _1[:prefix] == '10.9.0.0/16' } }
    assert_equal [:timeout, 130.0], row.call.values_at(:timer, :expires_in)
    at(200)
    assert_equal [:garbage, 100.0], row.call.values_at(:timer, :expires_in)
    refute row.call.key?(:garbage)
    refute @r.rows.find { _1[:kind] == :connected }.key?(:timer)
  end

  # --- output: regular and triggered updates (3.8, 3.10.1) ---

  def test_start_asks_every_interface_for_the_whole_table
    @r.start
    requests = @sent.map(&:last).select { _1.message.request? }
    assert_equal [%w[e1 224.0.0.9 520], %w[e2 224.0.0.9 520]], requests.map { [_1.interface, _1.to, _1.port.to_s] }
    assert requests.all? { _1.message.whole_table? }
  end

  def test_the_update_timer_moves_by_up_to_a_sixth_each_way
    @r.start
    at(30 * 200)
    times = @sent.select { |_, s| s.interface == 'e1' && s.message.response? }.map(&:first)
    gaps = times.each_cons(2).map { _2 - _1 }.select { _1 > 20 }
    assert_operator gaps.size, :>=, 190
    assert gaps.all? { _1.between?(25, 35) }, gaps.minmax.inspect
    assert_operator gaps.min, :<, 26
    assert_operator gaps.max, :>, 34
  end

  def test_a_lab_timer_of_5_s_varies_by_under_a_second
    build(timers: { update: 5 })
    @r.start
    at(5 * 200)
    times = @sent.select { |_, s| s.interface == 'e1' && s.message.response? }.map(&:first)
    gaps = times.each_cons(2).map { _2 - _1 }.select { _1 > 3 }
    assert gaps.all? { _1.between?(5 - 5.0 / 6, 5 + 5.0 / 6) }, gaps.minmax.inspect
  end

  def test_a_regular_update_carries_the_whole_table
    @r.start
    hear([{ prefix: '10.9.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
    at(40)
    assert_equal({ '10.0.12.0/24' => 1, '10.0.13.0/24' => 1, '10.9.0.0/16' => 2 }, tables('e1', from: 25).last)
  end

  def test_a_triggered_update_goes_at_once_and_then_one_per_hold
    build(random: FixedRandom.new, timers: { jitter: 0 })
    @r.start
    at(10)
    hear([{ prefix: '10.9.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
    at(10.5)
    hear([{ prefix: '10.8.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
    at(11)
    hear([{ prefix: '10.7.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
    at(20)
    sent = @sent.select { |t, s| t >= 10 && s.interface == 'e1' }
    assert_equal [10.0, 15.0], sent.map(&:first)
    assert_equal [{ '10.9.0.0/16' => 2 }, { '10.7.0.0/16' => 2, '10.8.0.0/16' => 2 }], tables('e1', from: 10)
  end

  def test_the_hold_is_1_to_5_seconds
    holds = 50.times.map do |i|
      build(random: Random.new(i), timers: { jitter: 0, update: 1000 })
      @r.start
      at(10)
      hear([{ prefix: '10.9.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
      hear([{ prefix: '10.8.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
      at(20)
      t = @sent.select { |tt, s| tt >= 10 && s.interface == 'e1' }.map(&:first)
      t[1] - t[0]
    end
    assert holds.all? { _1.between?(1, 5) }, holds.minmax.inspect
    assert_operator holds.uniq.size, :>, 40
  end

  def test_a_triggered_update_is_suppressed_when_the_regular_update_comes_first
    build(random: FixedRandom.new, timers: { jitter: 0 })
    @r.start
    at(57)
    hear([{ prefix: '10.9.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
    at(58)
    hear([{ prefix: '10.8.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
    at(61)
    assert_equal [57.0, 60.0], @sent.select { |t, s| t >= 57 && s.interface == 'e1' }.map(&:first)
    assert_equal 1, @r.counters[:triggered_suppressed]
    assert_equal 2, tables('e1', from: 60).last['10.8.0.0/16']
  end

  # The regular update said everything, so the next triggered update
  # carries only what changed after it.
  def test_a_regular_update_clears_the_change_flags
    build(random: FixedRandom.new, timers: { jitter: 0 })
    @r.start
    at(27)
    hear([{ prefix: '10.9.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
    at(28)
    hear([{ prefix: '10.8.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
    at(33)
    hear([{ prefix: '10.7.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
    assert_equal [27.0, 30.0, 33.0], @sent.select { |t, s| t >= 27 && s.interface == 'e1' }.map(&:first)
    assert_equal({ '10.7.0.0/16' => 2 }, tables('e1', from: 33).last)
  end

  def test_a_triggered_update_carries_only_the_changed_routes
    build(random: FixedRandom.new, timers: { jitter: 0 })
    @r.start
    hear([{ prefix: '10.9.0.0/16', metric: 1 }], iface: 'e2', from: '10.0.13.2')
    at(31)
    hear([{ prefix: '10.9.0.0/16', metric: 3 }], iface: 'e2', from: '10.0.13.2')
    assert_equal({ '10.9.0.0/16' => 4 }, tables('e1').last)
  end

  # --- split horizon (3.4.3) ---

  def split(mode)
    build(random: FixedRandom.new, plain: true)
    @r.add_interface('e1', address: '10.0.12.1/24', split_horizon: mode)
    @r.start
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    tables('e1').last['10.9.0.0/16']
  end

  def test_poisoned_reverse_is_the_default_and_sends_16_back
    assert_equal :poisoned_reverse, RIP::Router::Interface.new('x', address: '10.0.0.1/24').split_horizon
    assert_equal 16, split(:poisoned_reverse)
  end

  def test_simple_split_horizon_leaves_the_route_out
    assert_nil split(:simple)
  end

  def test_no_split_horizon_sends_the_route_back
    assert_equal 2, split(:none)
  end

  # Three routers on one LAN: the update for the LAN is one multicast,
  # so every router there gets the poisoned route, not only the one it
  # came from.
  def test_on_a_shared_lan_every_router_gets_the_poison
    net = Net.new
    net.router(:a, { 'e1' => [:lan, '10.0.1.1/24'] })
    net.router(:b, { 'e1' => [:lan, '10.0.1.2/24'], 'lo' => [:b, '10.9.0.1/24'] })
    net.router(:c, { 'e1' => [:lan, '10.0.1.3/24'] })
    net.start
    net.advance(40)
    a = net.sent(:a, from: 25).map(&:last).select { _1.message.response? }
    assert_equal ['224.0.0.9'], a.map(&:to).uniq
    assert_equal 16, a.last.message.entries.find { _1.prefix == '10.9.0.0/24' }.metric
    assert_equal [2, '10.0.1.2'], net[:c].route('10.9.0.0/24').to_hash.values_at(:metric, :from)
  end

  # --- requests (3.9.1) ---

  def ask(entries, version: 2, port: 520, from: A)
    @sent.clear
    q = RIP::Message.new(command: :request, version: version, entries: entries)
    @r.receive(RIP::Message.new(q.encode), interface: 'e1', source: from, port: port)
    @s.run_due
    @sent.map(&:last)
  end

  def test_a_whole_table_request_is_answered_with_split_horizon_to_its_address_and_port
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    (s,) = ask([{ afi: 0, metric: 16 }], port: 5000, from: '10.0.12.9')
    assert_equal ['e1', '10.0.12.9', 5000], [s.interface, s.to, s.port]
    assert_equal 16, s.message.entries.find { _1.prefix == '10.9.0.0/16' }.metric
  end

  def test_specific_entries_are_answered_as_they_are_in_their_order
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    (s,) = ask([{ prefix: '10.77.0.0/16', metric: 16 }, { prefix: '10.9.0.0/16', metric: 16 }], port: 5000)
    assert_equal [['10.77.0.0/16', 16], ['10.9.0.0/16', 2]], s.message.entries.map { [_1.prefix, _1.metric] }
  end

  def test_the_answer_has_the_requests_version
    (s,) = ask([{ address: '0.0.0.0', metric: 16, afi: 0 }], version: 1)
    assert_equal 1, s.message.version
  end

  def test_an_empty_request_has_no_answer
    assert_empty ask([])
  end

  # --- RIP-1 (3.7, 4.3) ---

  def rip1_router(send: :rip1)
    build(plain: true)
    @r.add_interface('in', address: '10.1.1.1/24', send: send, cost: 2)
    @r.add_interface('out', address: '192.168.1.1/24', send: send)
    @r.originate('10.1.2.0/24', metric: 3)
    @r.originate('10.1.4.0/24', metric: 2)
    @r.originate('10.1.2.64/26', metric: 4)
    @r.originate('10.1.5.5/32', metric: 1)
    @r.originate('10.0.0.0/7', metric: 1)
    @r.start
    at(1)
  end

  def wire(iface)
    @sent.map(&:last).select { _1.interface == iface && _1.message.response? }.last
  end

  def test_rip1_inside_its_network_sends_subnets_of_its_own_mask_and_hosts
    rip1_router
    s = wire('in')
    assert_equal '10.1.1.255', s.to
    assert_equal %w[10.1.1.0 10.1.2.0 10.1.4.0 10.1.5.5 192.168.1.0], s.message.entries.map(&:address)
  end

  def test_rip1_at_a_border_summarises_with_the_smallest_metric
    rip1_router
    s = wire('out')
    assert_equal '192.168.1.255', s.to
    # 10.0.0.0 at the smallest metric of its subnets, 10.1.1.0/24's 2;
    # not the host route's 1, and no /7.
    assert_equal '0201' + '0000' + '00020000' + '0a000000' + '00' * 8 + '00000002' +
                 '00020000' + 'c0a80100' + '00' * 8 + '00000001', s.message.to_shex
  end

  def test_rip1_suppresses_a_subnet_a_rip1_peer_would_take_for_a_host
    rip1_router
    refute_includes wire('in').message.entries.map(&:address), '10.1.2.64'
    assert_operator @r.counters[:rip1_suppressed], :>=, 1
  end

  # In RIP-1 a /7 would go as 10.0.0.0, like the summary; RIP-2's masks
  # under the same rules show it is not sent at all.
  def test_rip1_never_sends_a_supernet
    rip1_router(send: :compat)
    %w[in out].each { |i| refute_includes wire(i).message.entries.map(&:prefix), '10.0.0.0/7' }
    rip1_router
    refute_includes wire('in').message.entries.map(&:address), '10.0.0.0'
  end

  def test_compatibility_sends_rip2_broadcast_under_rip1s_rules
    rip1_router(send: :compat)
    s = wire('out')
    assert_equal [2, '192.168.1.255'], [s.message.version, s.to]
    assert_equal %w[10.0.0.0/8 192.168.1.0/24], s.message.entries.map(&:prefix)
  end

  def test_a_rip1_entry_takes_the_interfaces_mask_in_its_network_else_the_natural_one
    build(plain: true)
    @r.add_interface('in', address: '10.1.1.1/24')
    hear([{ address: '10.1.2.0', metric: 1 }, { address: '10.1.2.5', metric: 1 },
          { address: '172.16.0.0', metric: 1 }, { address: '192.168.5.0', metric: 1 },
          { address: '0.0.0.0', metric: 1 }], version: 1, iface: 'in', from: '10.1.1.2')
    assert_equal %w[0.0.0.0/0 10.1.1.0/24 10.1.2.0/24 10.1.2.5/32 172.16.0.0/16 192.168.5.0/24],
                 @r.routes.map(&:prefix)
  end

  def test_a_rip2_entry_without_a_mask_is_read_as_rip1
    hear([{ address: '10.5.0.0', mask: '0.0.0.0', metric: 1 }])
    refute_nil route('10.5.0.0/24')
  end

  # --- what Validation finds (rip.md, "RIP::Validation") ---

  def test_a_message_from_our_own_address_is_discarded
    hear([{ prefix: '10.9.0.0/16', metric: 1 }], from: '10.0.12.1')
    assert_nil route('10.9.0.0/16')
    assert_equal 1, @r.counters[:discarded]
    assert_equal [:source_is_own], @events.select { _2 == :finding }.map { _3[:finding].name }
  end

  def test_a_bad_entry_is_ignored_and_the_others_learned
    hear([{ prefix: '10.9.0.0/16', metric: 0 }, { prefix: '10.8.0.0/16', metric: 1 }])
    assert_nil route('10.9.0.0/16')
    refute_nil route('10.8.0.0/16')
    assert_equal 1, @r.counters[:entries_ignored]
  end

  def test_a_next_hop_off_the_network_is_taken_as_the_sender
    hear([{ prefix: '10.9.0.0/16', metric: 1, next_hop: '10.99.0.1' }])
    assert_equal A, route('10.9.0.0/16')[:next_hop]
  end

  def test_the_receive_switch_refuses_a_version
    build(plain: true)
    @r.add_interface('e1', address: '10.0.12.1/24', receive: :rip2)
    hear([{ address: '10.9.0.0', metric: 1 }], version: 1)
    assert_nil route('10.9.0.0/16')
  end

  def test_a_password_is_checked_and_sent
    build(random: FixedRandom.new, plain: true)
    @r.add_interface('e1', address: '10.0.12.1/24', password: 'pw')
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    hear([{ prefix: '10.8.0.0/16', metric: 1 }], auth: { type: :password, password: 'no' })
    hear([{ prefix: '10.7.0.0/16', metric: 1 }], auth: { type: :password, password: 'pw' })
    assert_equal %w[10.0.12.0/24 10.7.0.0/16], @r.routes.map(&:prefix)
    30.times { |i| @r.originate("10.200.#{i}.0/24") }
    @r.start
    at(1)
    full = @sent.map(&:last).select { _1.message.response? }.last(2)
    assert_equal [24, 8], full.map { _1.message.entries.size }
    assert_equal %w[pw pw], full.map { _1.message.auth.password }
  end

  # --- three routers ---

  def test_a_chain_converges_and_a_cut_is_told_at_once_after_the_timeout
    net = Net.new
    net.router(:a, { 'e1' => [:ab, '10.0.12.1/24'], 'lo' => [:a, '10.1.0.1/24'] })
    net.router(:b, { 'e1' => [:ab, '10.0.12.2/24'], 'e2' => [:bc, '10.0.23.2/24'] })
    net.router(:c, { 'e1' => [:bc, '10.0.23.3/24'], 'lo' => [:c, '10.3.0.1/24'] })
    net.start
    net.advance(10)
    assert_equal 3, net[:a].route('10.3.0.0/24').metric
    assert_equal 3, net[:c].route('10.1.0.0/24').metric
    net.cut(:bc)
    net.advance(200)
    a = net[:a].route('10.3.0.0/24')
    assert_equal 16, a.metric
    assert a.garbage.due.between?(300, 305), a.garbage.due.to_s
  end
end
