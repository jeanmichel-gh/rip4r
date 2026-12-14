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

# Mixed-vendor convergence, one failure (routescope docs/design/rip.md,
# the interop tier's gate): rip4rd and FRR's ripd on one ring.
#
#        10.0.1.0/24            10.0.2.0/24
#   A rip4rd ------------ B FRR ------------ C rip4rd   lo 10.99.0.1
#      |                                       |        sends 10.99.0.0/24
#      | 10.0.4.0/24, cost 2 at A  10.0.3.0/24 |
#      +--------------- D FRR -----------------+
#
# A reaches 10.99.0.0/24 through B, metric 3; through D it would be 4.
# The named link B-C fails: C's end set down, so B loses carrier. The
# route at A moves to the one replacement path, through D, FRR, and the
# old next hop leaves both kernels: A's (B) and B's (C). Traffic from A
# reaches C over D. Then the link comes back, and so does the path.
class FrrRing_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting

  P = '10.99.0.0/24'
  TIMERS = 'timers basic 5 15 10'

  def setup
    Rip4rdLab.need(self, frr: true)
    @lab = Rip4rdLab.new('rip4r-m').namespaces('a', 'b', 'c', 'd')
    @lab.link('a', 'eth1', '10.0.1.1/24', 'b', 'eth1', '10.0.1.2/24')
    @lab.link('b', 'eth2', '10.0.2.2/24', 'c', 'eth1', '10.0.2.3/24')
    @lab.link('c', 'eth2', '10.0.3.3/24', 'd', 'eth1', '10.0.3.4/24')
    @lab.link('d', 'eth2', '10.0.4.4/24', 'a', 'eth2', '10.0.4.1/24')
    %w[a b c d].each { @lab.forward(_1) }
    @lab.ip('c', 'addr add 10.99.0.1/32 dev lo')
    @lab.rip4rd('a', 'interfaces' => { 'eth1' => { 'address' => '10.0.1.1/24' },
                                       'eth2' => { 'address' => '10.0.4.1/24', 'cost' => 2 } })
    @lab.rip4rd('c', 'interfaces' => { 'eth1' => { 'address' => '10.0.2.3/24' }, 'eth2' => { 'address' => '10.0.3.3/24' } },
                     'redistribute' => [{ 'prefix' => P }])
    %w[b d].each { @lab.frr(_1, ['router rip', 'network eth1', 'network eth2', TIMERS]) }
  end

  def teardown
    @lab&.stop
  end

  def via(name) = @lab.rip_routes(name).find { _1[0] == P }&.at(3)
  def a_route = @lab.call('a', 'show.routes', 'prefix' => P)&.first&.values_at('metric', 'next_hop')
  def ping = system('ip', 'netns', 'exec', @lab.ns('a'), 'ping', '-c', '3', '-i', '0.2', '-W', '1', '10.99.0.1',
                    out: File::NULL, err: File::NULL)

  def test_one_link_fails_and_the_path_moves_through_the_other_vendor
    eventually(40, 'A reaching 10.99.0.0/24 through B, metric 3') { a_route == [3, '10.0.1.2'] }
    eventually(10, "B's kernel through C") { via('b') == '10.0.2.3' }
    assert_equal '10.0.1.2', via('a')
    assert ping, 'A reaches C through B'

    @lab.ip('c', 'link set eth1 down')
    t = now
    eventually(30, 'A moving to D, metric 4') { a_route == [4, '10.0.4.4'] }
    eventually(10, "A's kernel through D") { via('a') == '10.0.4.4' }
    eventually(30, "B's kernel no longer through C") { (v = via('b')) && v != '10.0.2.3' }
    assert_equal '10.0.1.1', via('b'), 'B now reaches it through A'
    moved = now - t
    assert ping, 'A reaches C through D'
    trace = IO.popen(['ip', 'netns', 'exec', @lab.ns('a'), 'ip', '-j', 'route', 'get', '10.99.0.1'], &:read)
    assert_include trace, '"gateway":"10.0.4.4"'

    @lab.ip('c', 'link set eth1 up')
    eventually(40, 'A back through B, metric 3') { a_route == [3, '10.0.1.2'] }
    eventually(10, "A's kernel through B again") { via('a') == '10.0.1.2' }
    eventually(30, "B's kernel through C again") { via('b') == '10.0.2.3' }
    assert ping, 'A reaches C through B again'
    puts "\nthe path moved in #{moved.round(1)} s"
  end
end
