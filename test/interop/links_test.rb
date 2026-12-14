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

# Links that fail under rip4rd, as root, in two namespaces:
#
#   x eth1 10.0.12.1 --- 10.0.12.2 eth1 y    y sends 10.9.0.0/16
#
# The far end set down takes x's carrier: x takes eth1 down at once, and
# its route through it leaves the kernel then, not when it times out
# (15 s here). Carrier back, x opens eth1 again and learns the route.
# The link deleted and made again has another index, and both open it
# anew. Measured first (2026-12-14): the peer set down leaves IFF_UP and
# takes IFF_RUNNING; each change is a netlink link event.
class Links_Interop_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting
  self.test_order = :defined

  P = '10.9.0.0/16'
  X = { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } } }.freeze
  Y = { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.2/24' } }, 'redistribute' => [{ 'prefix' => P }] }.freeze

  class << self
    attr_accessor :lab

    def shutdown
      lab&.stop
    end
  end

  def setup
    Rip4rdLab.need(self)
    self.class.lab ||= Rip4rdLab.new('rip4r-l').namespaces('x', 'y').tap do |lab|
      lab.link('x', 'eth1', '10.0.12.1/24', 'y', 'eth1', '10.0.12.2/24')
      lab.rip4rd('x', X)
      lab.rip4rd('y', Y)
    end
    @lab = self.class.lab
  end

  def learned = @lab.rip_routes('x').map(&:first).include?(P)
  def eth1 = @lab.call('x', 'show.interfaces')&.find { _1['name'] == 'eth1' }&.values_at('state', 'error')

  def test_1_carrier_lost_takes_the_route_out_at_once
    eventually(20, 'x learning 10.9.0.0/16') { learned }
    @lab.ip('y', 'link set eth1 down')
    t = now
    eventually(10, 'x taking 10.9.0.0/16 out of the kernel') { !learned }
    took = now - t
    assert_operator took, :<, 2.0, "#{took.round(2)} s, against the 15 s timeout"
    assert_equal %w[waiting no\ carrier], eth1
    assert_match(/eth1 down: no carrier/, @lab.log('x'))
  end

  def test_2_carrier_back_and_the_route_with_it
    @lab.ip('y', 'link set eth1 up')
    eventually(10, 'x opening eth1 again') { eth1 == ['up', nil] }
    eventually(10, 'x learning 10.9.0.0/16 again') { learned }
  end

  # The link deleted: both ends' interfaces go. Made again, with another
  # index, both open it anew.
  def test_3_the_link_deleted_and_made_again
    eventually(20, 'x learning 10.9.0.0/16') { learned }
    @lab.ip('x', 'link del eth1')
    eventually(5, 'x seeing eth1 gone') { eth1 == ['waiting', 'not there'] }
    assert_false learned
    @lab.link('x', 'eth1', '10.0.12.1/24', 'y', 'eth1', '10.0.12.2/24')
    eventually(10, 'x learning 10.9.0.0/16 on the new link') { learned }
    assert_equal ['up', nil], eth1
  end

  # Our end set down: the kernel drops what goes through it, and rip4rd
  # says why it waits.
  def test_4_our_end_set_down
    eventually(20, 'x learning 10.9.0.0/16') { learned }
    @lab.ip('x', 'link set eth1 down')
    eventually(5, 'x taking eth1 down') { eth1 == ['waiting', 'administratively down'] }
    assert_false learned
    @lab.ip('x', 'link set eth1 up')
    eventually(10, 'x learning 10.9.0.0/16 again') { learned }
  end
end
