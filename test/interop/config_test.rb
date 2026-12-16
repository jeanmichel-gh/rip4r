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

# config.* on running rip4rd, as root, in two namespaces, seen in the
# neighbor's kernel:
#
#   x eth1 10.0.12.1 --- 10.0.12.2 eth1 y
#
# A route x is told to redistribute reaches y's kernel, and leaves it
# when x withdraws it; a rollback puts the first file back; a key read
# once is refused and x goes on as it was.
class Config_Interop_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting
  self.test_order = :defined

  X = { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } } }.freeze
  Y = { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.2/24' } } }.freeze

  class << self
    attr_accessor :lab

    def shutdown
      lab&.stop
    end
  end

  def setup
    Rip4rdLab.need(self)
    self.class.lab ||= Rip4rdLab.new('rip4r-c').namespaces('x', 'y').tap do |lab|
      lab.link('x', 'eth1', '10.0.12.1/24', 'y', 'eth1', '10.0.12.2/24')
      lab.rip4rd('x', X)
      lab.rip4rd('y', Y)
    end
    @lab = self.class.lab
  end

  def y_has(prefix) = @lab.rip_routes('y').map(&:first).include?(prefix)
  def x(method, params = {}) = @lab.call('x', method, params)

  def test_1_a_route_committed_reaches_the_neighbors_kernel
    eventually(20, 'x answering') { x('show.interfaces')&.first&.fetch('state') == 'up' }
    assert_equal({ 'errors' => [] }, x('config.load', 'lines' => ['set redistribute 10.9.0.0/16 metric 3']))
    assert_equal ['set redistribute 10.9.0.0/16 metric 3'], x('config.compare')
    r = x('config.commit', 'comment' => '10.9')
    assert_equal [true, []], r.values_at('ok', 'errors')
    eventually(10, "10.9.0.0/16 in y's kernel") { y_has('10.9.0.0/16') }
    assert_equal 4, @lab.call('y', 'show.routes', 'prefix' => '10.9.0.0/16').first['metric']
  end

  def test_2_a_rollback_withdraws_it
    assert_equal({ 'rollback' => 1, 'changed' => true }, x('config.rollback', 'number' => 1))
    assert_equal ['delete redistribute'], x('config.compare')
    assert x('config.commit')['ok']
    eventually(10, "10.9.0.0/16 out of y's kernel") { !y_has('10.9.0.0/16') }
    assert_equal [nil, '10.9'], x('config.history').map { _1['comment'] }
  end

  def test_3_a_key_read_once_is_refused_and_x_runs_on
    x('config.load', 'lines' => ['set timers update 7', 'set redistribute 10.8.0.0/16 metric 1'])
    r = x('config.commit')
    assert_false r['ok']
    assert_match(/\Atimers update cannot change while rip4rd runs/, r['errors'].first)
    assert_equal({ 'discarded' => true, 'changed' => false }, x('config.discard'))
    assert_false y_has('10.8.0.0/16')
    assert_equal 'up', x('show.interfaces').first['state']
  end
end
