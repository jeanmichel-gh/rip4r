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

# rip4rd's routes in a real kernel, as root, in two namespaces:
#
#   x eth1 10.0.12.1 --- 10.0.12.2 eth1 y
#
# x sends 10.9.0.0/16, 10.8.0.0/16 and 10.7.0.0/16. Before y starts, its
# kernel has a static route to 10.8.0.0/16 at metric 120, ours; an OSPF
# route to 10.7.0.0/16 at metric 110; and a route of ours, protocol 189,
# to 10.6.0.0/16, left as by a rip4rd that crashed. rip.md's three
# rules, each beside a static and an OSPF route: rip4rd replaces or
# deletes only a route with its protocol, never overwrites another
# protocol's route to the same prefix, and refuses a protocol another
# daemon uses (that one is test/unit/daemon/config_test.rb).
#
# Root's tier: it omits without root, unless RIP4R_REQUIRE_FRR is set,
# as in CI, and then it fails.
class Kernel_Interop_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting
  self.test_order = :defined

  FILES = {
    'x' => { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } },
             'redistribute' => %w[10.9.0.0/16 10.8.0.0/16 10.7.0.0/16].map { { 'prefix' => _1 } } },
    'y' => { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.2/24' } } }
  }.freeze

  class << self
    attr_accessor :lab

    def shutdown
      lab&.stop
    end
  end

  def self.make_lab
    Rip4rdLab.new('rip4r-k').namespaces('x', 'y').tap do |lab|
      lab.link('x', 'eth1', '10.0.12.1/24', 'y', 'eth1', '10.0.12.2/24')
      lab.ip('y', 'route add 10.8.0.0/16 via 10.0.12.1 proto static metric 120')
      lab.ip('y', 'route add 10.7.0.0/16 via 10.0.12.1 proto ospf metric 110')
      lab.ip('y', 'route add 10.6.0.0/16 via 10.0.12.1 proto rip metric 120')
      lab.rip4rd('x', FILES['x'])
      lab.rip4rd('y', FILES['y'])
    end
  end

  STATIC = ['10.8.0.0/16', 'static', 120, '10.0.12.1'].freeze
  OSPF = ['10.7.0.0/16', 'ospf', 110, '10.0.12.1'].freeze

  def setup
    Rip4rdLab.need(self)
    self.class.lab ||= self.class.make_lab
    @lab = self.class.lab
  end

  def routes = @lab.routes('y')
  def rip_routes = @lab.rip_routes('y')

  # Ours in at 120 beside OSPF's; the static at our metric left alone,
  # and show.routes says why ours is not there.
  def test_1_ours_go_in_and_the_others_stay
    eventually(20, 'y installing 10.9.0.0/16 and 10.7.0.0/16') do
      rip_routes.map(&:first).include?('10.9.0.0/16') && rip_routes.map(&:first).include?('10.7.0.0/16')
    end
    assert_include routes, ['10.9.0.0/16', 'rip', 120, '10.0.12.1']
    assert_include routes, ['10.7.0.0/16', 'rip', 120, '10.0.12.1']
    assert_include routes, OSPF
    assert_include routes, STATIC
    assert_equal [STATIC], routes.select { _1[0] == '10.8.0.0/16' }
    r = @lab.call('y', 'show.routes', 'prefix' => '10.8.0.0/16').first
    assert_equal [2, 'another route to 10.8.0.0/16 with metric 120 is in the kernel'], r.values_at('metric', 'kernel')
    assert_match(/kernel refused to add 10.8.0.0\/16/, @lab.log('y'))
  end

  # The route left by a rip4rd before is kept for the hold, 15 s here,
  # then deleted, since no neighbor sends it.
  def test_2_a_route_from_before_goes_after_the_hold
    eventually(25, 'y deleting 10.6.0.0/16 after the hold') { !rip_routes.map(&:first).include?('10.6.0.0/16') }
    assert_equal false, @lab.call('y', 'show.kernel')['holding']
  end

  # TERM: ours leave y's kernel, the static and OSPF's stay; started
  # again, y puts them back.
  def test_3_stop_takes_ours_out_and_a_start_puts_them_back
    eventually(20, 'y installing 10.9.0.0/16') { rip_routes.any? }
    @lab.stop_rip4rd('y')
    assert_equal [], rip_routes
    assert_equal [OSPF, STATIC].sort, routes
    @lab.rip4rd('y', FILES['y'])
    eventually(20, 'y installing 10.9.0.0/16 again') { rip_routes.size == 2 }
  end

  # x stops: y's routes time out and leave its kernel; the others stay.
  def test_4_routes_that_time_out_leave_the_kernel
    eventually(20, 'y installing 10.9.0.0/16') { rip_routes.size == 2 }
    @lab.stop_rip4rd('x')
    eventually(25, 'y deleting its routes when they time out') { rip_routes.empty? }
    assert_equal [OSPF, STATIC].sort, routes
  end
end
