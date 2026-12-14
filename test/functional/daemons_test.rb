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
require 'rip/daemon/core'
require 'rip/daemon/loopback'

# rip4rd's Cores over the in-memory network, on one manual clock: what
# the daemons do with each other, in octets, through the file and the
# show methods the API answers with.
class Daemons_Test < Test::Unit::TestCase
  include RIP

  # Three routers in a chain, a - lan1 - b - lan2 - c, each from its file.
  def chain(timers: {})
    @s = Runtime::Scheduler.new(Runtime::ManualClock.new)
    @net = Daemon::Loopback.new(@s)
    @cores = {}
    {
      a: { 'eth1' => [:lan1, '10.0.12.1/24'] },
      b: { 'eth1' => [:lan1, '10.0.12.2/24'], 'eth2' => [:lan2, '10.0.23.2/24'] },
      c: { 'eth1' => [:lan2, '10.0.23.3/24'] }
    }.each_with_index do |(name, ifaces), i|
      file = { 'interfaces' => ifaces.transform_values { |(_, a)| { 'address' => a } }, 'timers' => timers }
      file['redistribute'] = [{ 'prefix' => '10.9.0.0/16', 'metric' => 1 }] if name == :a
      core = Daemon::Core.new(config: Daemon::Config.new(file), transport: @net.port(name), scheduler: @s,
                              random: Random.new(i))
      ifaces.each { |ifname, (lan, address)| @net.attach(name, core, interface: ifname, lan: lan, address: address) }
      @cores[name] = core
    end
    @cores.each_value(&:start)
    # b's first triggered update goes at its start, so the one with a's
    # routes waits out the 1 to 5 s hold of 3.10.1.
    @s.advance(6)
  end

  def route(core, prefix) = @cores[core].routes.find { _1[:prefix] == prefix }

  def test_the_chain_learns_every_network
    chain
    assert_equal [3, '10.0.23.2', :timeout], route(:c, '10.9.0.0/16').values_at(:metric, :next_hop, :timer)
    assert_equal 2, route(:c, '10.0.12.0/24')[:metric]
    assert_equal 2, route(:a, '10.0.23.0/24')[:metric]
    assert_equal [['10.0.23.2', 'eth1']], @cores[:c].neighbors.map { _1.values_at(:address, :interface) }
    assert_equal [%w[10.0.12.1 eth1], %w[10.0.23.3 eth2]], @cores[:b].neighbors.map { _1.values_at(:address, :interface) }
  end

  # A cut LAN: b stops hearing a, its route times out at the file's 15 s,
  # c hears metric 16 at once by a triggered update, and both remove the
  # route at the garbage timer, 10 s after (the lab timers of rip.md's
  # answer 5).
  def test_a_cut_lan_times_out_on_the_files_timers
    chain(timers: { 'update' => 5, 'timeout' => 15, 'garbage' => 10 })
    @net.cut(:lan1)
    @s.advance(20)
    assert_equal 16, route(:c, '10.9.0.0/16')[:metric]
    @s.advance(15)
    assert_nil route(:b, '10.9.0.0/16')
    assert_nil route(:c, '10.9.0.0/16')
    downs = @cores[:c].events.since(0).select { _1.kind == :route && _1.data[:event] == :down }
    assert_equal ['10.9.0.0/16 down, metric 16 via 10.0.23.2'], downs.map(&:message).grep(/10\.9/)
  end

  # A Fault entry, as octets from a neighbor that is not a daemon: b
  # names the finding on that neighbor and in its events, and goes on.
  def test_a_fault_from_a_neighbor_is_counted_on_it
    chain
    @cores[:b].receive(Fault.wire(:bad_metric, peer: '10.0.12.9', receiver: '10.0.12.2/24'), interface: 'eth1',
                                                                                             source: '10.0.12.9')
    n = @cores[:b].neighbors.find { _1[:address] == '10.0.12.9' }
    assert_equal [{ bad_metric: 1 }, {}], n.values_at(:bad_entries, :bad_messages)
    assert_equal :bad_metric, @cores[:b].events.since(0).select { _1.kind == :finding }.last.data[:finding]
    assert_equal 2, route(:b, Fault::ROUTE)[:metric], 'the correct entry beside it is learned'
  end

  def test_clear_routes_brings_them_back_from_the_neighbors
    chain
    @cores[:c].clear_routes
    @s.advance(0.1)
    assert_equal [3, :timeout], route(:c, '10.9.0.0/16').values_at(:metric, :timer)
  end
end
