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

# Each RIP::Behaviour against our Router on one manual clock: what RFC
# 2453 expects of us, rip.md's table "RIP::Fault and RIP::Behaviour".
class Behaviours_Test < Test::Unit::TestCase
  P = '10.7.0.0/16'

  # [time, type, metric, from] of each route event for prefix at R.
  def watch(router, prefix = P)
    log = []
    router.on_event { |t, d| log << [@n.now, t, d[:metric], d[:from]] if t != :finding && d[:prefix] == prefix }
    log
  end

  def last_update(name, prefix = P)
    @n.sent(name).select { |_, s| s.message.response? && s.message.entries.any? { _1.prefix == prefix } }.last[0]
  end

  # silent: its routes time out 180 s after its last update, are sent
  # with metric 16, and go 120 s later (3.8).
  def test_silent
    @n = Net.new
    r = @n.router('R', { 'e1' => [:lan1, '10.0.12.1/24'], 'e2' => [:lan2, '10.0.13.1/24'] })
    b = @n.behaviour('B', :silent, { 'e1' => [:lan1, '10.0.12.2/24'] }, after: 10)
    b.originate(P)
    log = watch(r)
    @n.start
    @n.advance(400)
    quiet = last_update('B')
    assert_operator quiet, :<, 10
    assert_equal [[0.0, :add, 2, '10.0.12.2'], [quiet + 180, :down, 16, '10.0.12.2'],
                  [quiet + 300, :gone, 16, '10.0.12.2']], log
    assert_equal 16, @n.sent('R', from: quiet + 180).find { |_, s| s.interface == 'e2' }[1].message.entries
                                                      .find { _1.prefix == P }.metric
  end

  # poison: the route starts deletion at once; the repeats leave its
  # deadline as it is (3.8, 3.9.2).
  def test_poison
    @n = Net.new
    r = @n.router('R', { 'e1' => [:lan1, '10.0.12.1/24'] })
    @n.behaviour('B', :poison, { 'e1' => [:lan1, '10.0.12.2/24'] }, after: 10, period: 5).originate(P)
    log = watch(r)
    @n.start
    @n.advance(11)
    assert_equal [[0.0, :add, 2, '10.0.12.2'], [10.0, :down, 16, '10.0.12.2']], log
    due = r.route(P).garbage.due
    @n.advance(100)
    assert_equal due, r.route(P).garbage.due
    @n.advance(20)
    assert_equal [10.0 + 120, :gone], log.last[0, 2]
  end

  # no_split_horizon, RFC 2453 3.4.2 and 3.4.3: R's network fails just
  # before X's update, and R's triggered poison is lost. R adopts X's
  # route back to it. R's own split horizon decides what follows:
  # poisoned reverse breaks the loop at once, simple split horizon only
  # when X's route times out, none counts to infinity.
  def loop_after_failure(split_horizon, lose: true)
    @n = Net.new
    r = @n.router('R', { 'e1' => [:lan1, '10.0.12.1/24', { split_horizon: split_horizon }],
                         'e2' => [:stub, '10.5.0.1/24'] })
    x = @n.behaviour('X', :no_split_horizon, { 'e1' => [:lan1, '10.0.12.2/24'] })
    @n.start
    @n.advance(40)
    @n.scheduler.run_until(x.next_update - 0.5)
    log = watch(r, '10.5.0.0/24')
    failed = @n.now
    @n.cut(:lan1) if lose
    r.interface_down('e2')
    @n.scheduler.run_due
    @n.mend(:lan1)
    @n.advance(600)
    log.map { |t, type, metric, _| [(t - failed).round(1), type, metric] }
  end

  def test_no_split_horizon_and_our_poisoned_reverse
    log = loop_after_failure(:poisoned_reverse)
    assert_equal [[0.0, :down, 16], [0.5, :add, 3], [1.6, :down, 16], [121.6, :gone, 16]], log
  end

  def test_no_split_horizon_and_our_simple_split_horizon
    log = loop_after_failure(:simple)
    assert_equal %i[down add down gone], log.map { _1[1] }
    looped = log[2][0] - log[1][0]
    assert_operator looped, :>, 150, 'until X\'s route from R times out, 180 s after R\'s last update to it'
    assert_operator looped, :<, 180
  end

  def test_no_split_horizon_and_ours_off_counts_to_infinity
    log = loop_after_failure(:none)
    assert_equal [16, 3, 5, 7, 9, 11, 13, 15, 16, 16], log.map(&:last)
    assert_equal %i[down add change change change change change change down gone], log.map { _1[1] }
  end

  # When R's poison gets through, X learns 16 from R before it can
  # advertise the route back, whatever R's split horizon.
  def test_no_split_horizon_with_the_poison_delivered
    %i[poisoned_reverse simple none].each do |sh|
      assert_equal %i[down gone], loop_after_failure(sh, lose: false).map { _1[1] }, sh
    end
  end

  # flap: R's triggered updates are held to one per 1 to 5 s (3.10.1),
  # however fast B changes.
  def test_flap
    @n = Net.new
    r = @n.router('R', { 'e1' => [:lan1, '10.0.12.1/24'], 'e2' => [:lan2, '10.0.13.1/24'] })
    @n.behaviour('B', :flap, { 'e1' => [:lan1, '10.0.12.2/24'] }, after: 10, period: 0.5)
    c = @n.router('C', { 'e1' => [:lan2, '10.0.13.3/24'] })
    @n.start
    @n.advance(70)
    # A triggered update on e2 carries P alone; a regular one, the table.
    triggered = @n.sent('R', from: 10).select { |_, s| s.interface == 'e2' && s.message.entries.map(&:prefix) == [P] }
    gaps = triggered.map(&:first).each_cons(2).map { |a, b| b - a }
    assert_operator triggered.size, :>=, 10
    assert gaps.all? { _1 >= 1.0 }, "gaps #{gaps.map { _1.round(2) }}"
    assert_operator r.counters[:triggered], :<=, 61
    refute_nil c.route(P), 'C still hears of the route'
  end

  # equal_metric: R keeps A's route while A talks; when A goes quiet, R
  # takes B's equal one once A's is halfway to its timeout, 90 s, not
  # after 180 s (3.9.2). With the heuristic off, R waits for the timeout.
  def equal_metric(halfway)
    @n = Net.new
    r = @n.router('R', { 'e1' => [:lan1, '10.0.12.1/24'], 'e2' => [:lan2, '10.0.13.1/24'] }, halfway: halfway)
    @n.router('A', { 'e1' => [:lan1, '10.0.12.2/24'] }).originate(P)
    @n.behaviour('B', :equal_metric, { 'e1' => [:lan2, '10.0.13.2/24'] }, after: 5)
    log = watch(r)
    @n.start
    @n.advance(60)
    @n.cut(:lan1)
    quiet = last_update('A')
    @n.advance(400)
    [r, quiet, log]
  end

  def test_equal_metric_with_the_halfway_heuristic
    r, quiet, log = equal_metric(true)
    assert_equal [:add, '10.0.12.2'], log[0].values_at(1, 3)
    switched = log.find { _1[3] == '10.0.13.2' }
    assert_equal [:change, 2], switched.values_at(1, 2)
    assert_operator switched[0] - quiet, :>=, 90
    assert_operator switched[0] - quiet, :<, 180
    assert_equal 1, r.counters[:halfway]
    assert_equal 2, log.size, 'no outage: the route moved'
  end

  def test_equal_metric_without_the_heuristic
    r, quiet, log = equal_metric(false)
    assert_equal [[quiet + 180, :down, 16, '10.0.12.2']], log.select { _1[1] == :down }
    assert_equal '10.0.13.2', log.find { _1[0] > quiet + 180 && _1[1] == :add }[3]
    assert_equal 0, r.counters[:halfway]
  end

  # storm: R's routes stay as they are, and the inputs are counted.
  def test_storm
    @n = Net.new
    r = @n.router('R', { 'e1' => [:lan1, '10.0.12.1/24'] })
    @n.behaviour('B', :storm, { 'e1' => [:lan1, '10.0.12.2/24'] }, after: 10).originate(P)
    log = watch(r)
    @n.start
    @n.advance(10)
    before = r.counters[:received]
    sent = @n.sent('R').size
    @n.advance(10)
    assert_operator r.counters[:received] - before, :>=, 100
    assert_equal [[0.0, :add, 2, '10.0.12.2']], log
    assert_operator @n.sent('R').size - sent, :<=, 1, 'R sends no more than its own timer asks'
  end
end
