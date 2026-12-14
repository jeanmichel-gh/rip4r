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
require 'rip/behaviour'
require 'rip/runtime/clock'
require 'rip/runtime/scheduler'

# Each script on its own: what the neighbor sends, and when. What our
# Router does about it is test/functional/behaviours_test.rb.
class Behaviour_Test < Test::Unit::TestCase
  include RIP

  P = '10.7.0.0/16'

  def peer(name, **options)
    @s = Runtime::Scheduler.new(Runtime::ManualClock.new)
    @b = Behaviour.new(name, scheduler: @s, random: Random.new(3), **options)
    @b.add_interface('e1', address: '10.0.12.2/24')
    @sent = []
    @b.on_send { |s| @sent << [@s.now, s] }
    @b
  end

  # The responses from a time on, as [time, {prefix => metric}].
  def responses(from: 0)
    @sent.select { |t, s| t >= from && s.message.response? }
         .map { |t, s| [t, s.message.entries.to_h { [_1.prefix, _1.metric] }] }
  end

  def test_every_script_says_what_it_is
    assert_equal %i[silent poison no_split_horizon flap equal_metric storm], Behaviour::SCRIPTS.keys
    Behaviour::SCRIPTS.each_key do |name|
      b = peer(name)
      refute_empty b.description
      refute_empty b.expect
      assert_match(/\ARFC 2453 \d/, b.rfc)
    end
  end

  def test_an_unknown_script_or_period_is_refused
    assert_raise(ArgumentError) { peer(:chatty) }
    assert_raise(ArgumentError) { peer(:storm, period: 0) }
  end

  def test_silent_stops_sending_after
    peer(:silent, after: 10)
    @b.start
    @s.advance(200)
    assert_equal [0.0], @sent.map(&:first).uniq, 'its request and first update, then nothing'
  end

  def test_poison_sends_every_route_with_16_again_and_again
    peer(:poison, after: 2, period: 5).originate(P, metric: 3)
    @b.start
    @s.advance(13)
    assert_equal [[0.0, { '10.0.12.0/24' => 1, P => 3 }], [2.0, { '10.0.12.0/24' => 16, P => 16 }],
                  [7.0, { '10.0.12.0/24' => 16, P => 16 }], [12.0, { '10.0.12.0/24' => 16, P => 16 }]],
                 responses
    assert_equal 3, @b.route(P).metric, 'its own table is as it was'
  end

  def test_no_split_horizon_sends_with_split_horizon_off
    peer(:no_split_horizon)
    assert_equal :none, @b.interfaces['e1'].split_horizon
    @b.add_interface('e2', address: '10.0.13.2/24', split_horizon: :simple)
    assert_equal :none, @b.interfaces['e2'].split_horizon
  end

  def test_flap_withdraws_and_gives_back_its_route
    peer(:flap, after: 1, period: 4, metric: 2)
    @b.start
    metrics = []
    @s.advance(0)
    [0.5, 1.5, 5.5, 9.5, 13.5].each do |t|
      @s.run_until(t)
      metrics << [t, @b.route(P).metric]
    end
    assert_equal [[0.5, 2], [1.5, 16], [5.5, 2], [9.5, 16], [13.5, 2]], metrics
  end

  def test_equal_metric_advertises_its_route_from_after
    peer(:equal_metric, after: 20, metric: 4)
    @b.start
    @s.run_until(19)
    assert_nil @b.route(P)
    @s.run_until(21)
    assert_equal [4, :static], [@b.route(P).metric, @b.route(P).kind]
  end

  def test_storm_sends_a_full_update_every_period
    peer(:storm, after: 1)
    @b.start
    @s.advance(2)
    times = responses(from: 1).map(&:first)
    assert_equal 11, times.size, '1.0, 1.1, ... 2.0'
    assert times.each_cons(2).all? { |a, b| (b - a - 0.1).abs < 1e-9 }
  end

  # rip4r-sim's POST /api/stop with script: the script's acts stop, and
  # the Router sends as it would.
  def test_a_stopped_script_does_no_more
    peer(:poison, after: 2, period: 5)
    @b.start
    @s.advance(8)
    @b.stop
    assert @b.stopped?
    @s.advance(25)
    later = responses(from: 8)
    refute_empty later, 'its regular updates go on'
    assert later.all? { |_, routes| routes['10.0.12.0/24'] == 1 }, 'not poisoned'
    assert_operator later.size, :<=, 2, 'no table every 5 s'

    peer(:flap, after: 1, period: 4)
    @b.start
    @s.run_until(1.5)
    @b.stop
    @s.run_until(20)
    assert_equal 16, @b.route(P).metric, 'not given back'
  end

  # rip4r-sim's /api/behave takes a Router already running.
  def test_a_running_router_is_taken_over
    s = Runtime::Scheduler.new(Runtime::ManualClock.new)
    r = Router.new(scheduler: s)
    b = Behaviour.new(:silent, router: r, after: 0)
    assert_same r, b.router
    assert_same s, b.scheduler
  end
end
