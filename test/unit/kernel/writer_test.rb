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
require 'rip/kernel/memory'
require 'rip/kernel/writer'

# The kernel writer on an in-memory kernel with the measured rules:
# rip.md's three, each beside a static and an OSPF route to the same
# prefix, and what comes before and after them.
class Writer_Test < Test::Unit::TestCase
  include RIP

  P = '10.9.0.0/16'
  OSPF = 188

  def setup
    @s = Runtime::Scheduler.new(Runtime::ManualClock.new)
    @k = Kernel::Memory.new
    @said = []
    build
  end

  def build(hold: 15.0)
    @w = Kernel::Writer.new(backend: @k, scheduler: @s, hold: hold, say: ->(l, m, _d) { @said << [l, m] })
  end

  def rip(type = :add, prefix: P, via: '10.0.12.2', metric: 2, kind: :rip, interface: 'eth1')
    @w.event(type, { prefix: prefix, metric: metric, kind: kind, next_hop: via, interface: interface, from: via })
  end

  def table = @k.all.map { [_1.prefix, _1.gateway, _1.metric, _1.protocol] }.sort

  def test_a_learned_route_goes_in_at_120_and_follows_the_router
    @w.start
    rip
    assert_equal [[P, '10.0.12.2', 120, 189]], table
    assert_equal :installed, @w.state(P)
    rip(:change, metric: 3)
    assert_equal [[:add, P]], @k.requests, 'a new RIP metric alone changes nothing in the kernel'
    rip(:change, via: '10.0.12.3')
    assert_equal [[P, '10.0.12.3', 120, 189]], table
    assert_equal [:add, :replace], @k.requests.map(&:first), 'ours is replaced, not deleted and added'
    rip(:down, metric: 16)
    assert_equal [], table
    assert_nil @w.state(P)
  end

  def test_connected_static_and_unreachable_routes_stay_out
    @w.start
    rip(kind: :connected, via: nil)
    rip(prefix: '10.8.0.0/16', kind: :static, via: nil)
    rip(prefix: '10.7.0.0/16', metric: 16)
    assert_equal [], @k.requests
  end

  # A local route that replaces a learned one takes the learned one out.
  def test_a_route_that_becomes_local_leaves_the_kernel
    @w.start
    rip
    rip(:change, kind: :static, via: nil)
    assert_equal [], table
  end

  # Never overwrites another protocol's route: a static at our metric
  # refuses our add, and nothing replaces it.
  def test_a_static_route_at_our_metric_refuses_ours_and_stays
    @k.foreign(P, gateway: '10.0.12.9', metric: 120)
    @w.start
    rip
    assert_equal [[P, '10.0.12.9', 120, 4]], table
    assert_equal "another route to #{P} with metric 120 is in the kernel", @w.state(P)
    @s.advance(20)
    assert_equal [:add] * 5, @k.requests.map(&:first), 'tried again every 5 s, an add each time'
    assert_equal 1, @said.count { _1[1].start_with?("kernel refused to add #{P}") }, 'said once'
    assert_equal [[P, '10.0.12.9', 120, 4]], table
  end

  def test_a_refused_route_goes_in_once_the_other_leaves
    @k.foreign(P, gateway: '10.0.12.9', metric: 120)
    @w.start
    rip
    @k.remove(P, 120) # the administrator deletes the static
    @s.advance(5)
    assert_equal [[P, '10.0.12.2', 120, 189]], table
    assert_equal :installed, @w.state(P)
    assert_include @said.map(&:last), "kernel took the add of #{P} via 10.0.12.2 dev eth1 metric 120"
    @s.advance(30)
    assert_equal 2, @k.requests.size, 'no more tries'
  end

  # An OSPF route to the prefix at another metric: both stay, and our
  # delete leaves OSPF's.
  def test_an_ospf_route_at_another_metric_stays_beside_ours
    @k.foreign(P, gateway: '10.0.12.8', metric: 110, protocol: OSPF)
    @w.start
    rip
    assert_equal [[P, '10.0.12.2', 120, 189], [P, '10.0.12.8', 110, OSPF]], table
    rip(:down, metric: 16)
    assert_equal [[P, '10.0.12.8', 110, OSPF]], table
  end

  # Our route gone from the kernel and a static put at its place: our
  # delete names protocol 189, and the static stays.
  def test_a_delete_never_takes_another_protocols_route
    @w.start
    rip
    @k.remove(P, 120)
    @k.foreign(P, gateway: '10.0.12.9', metric: 120)
    rip(:down, metric: 16)
    assert_equal [[P, '10.0.12.9', 120, 4]], table
  end

  # After a restart, ours from before stay for the hold: a route wanted
  # again is replaced in place, the others are deleted when it ends.
  def test_routes_from_before_are_kept_for_the_hold
    @k.replace(Kernel::Route.new(prefix: P, gateway: '10.0.12.2', interface: 'eth1', metric: 120))
    @k.replace(Kernel::Route.new(prefix: '10.8.0.0/16', gateway: '10.0.12.2', interface: 'eth1', metric: 120))
    @k.foreign('10.7.0.0/16', gateway: '10.0.12.9', metric: 120)
    @k.requests.clear
    @w.start
    @s.advance(10)
    rip(via: '10.0.12.3')
    assert_equal [[:replace, P]], @k.requests
    assert @w.to_hash[:holding]
    @s.advance(5)
    assert_equal [['10.7.0.0/16', '10.0.12.9', 120, 4], [P, '10.0.12.3', 120, 189]], table
    assert_false @w.to_hash[:holding]
  end

  def test_stop_takes_ours_out_and_leaves_the_others
    @k.foreign('10.7.0.0/16', gateway: '10.0.12.9', metric: 120)
    @w.start
    rip
    rip(prefix: '10.6.0.0/16')
    @w.stop
    assert_equal [['10.7.0.0/16', '10.0.12.9', 120, 4]], table
  end

  def test_a_delete_that_fails_is_tried_again
    @w.start
    rip
    @k.refuse(P, Kernel::Uncertain.new('no reply from the kernel within 1.0 s'))
    rip(:down, metric: 16)
    assert_equal 1, table.size
    @k.refuse(P, nil)
    @s.advance(5)
    assert_equal [], table
  end
end
