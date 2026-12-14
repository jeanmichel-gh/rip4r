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

# rip4r-sim against rip4rd over the wire, as root: each in its own
# namespace, on port 520.
#
#   r eth1 10.0.12.1 --- 10.0.12.2 eth1 s (rip4r-sim)
#
# What test/functional/sim_test.rb shows in one process, here through
# the sockets, the raw socket for a forged source, and the kernel.
class Sim_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting

  P = '10.5.0.0/16'

  def setup
    Rip4rdLab.need(self)
    @lab = Rip4rdLab.new('rip4r-s').namespaces('r', 's')
    @lab.link('r', 'eth1', '10.0.12.1/24', 's', 'eth1', '10.0.12.2/24')
    # So a forged source off the link reaches rip4rd: see the last test.
    @lab.rp_filter('r', 'eth1', 0)
    @lab.rip4rd('r', 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } },
                     'redistribute' => [{ 'prefix' => '10.9.0.0/16' }])
    eventually(10, 'rip4rd up') { @lab.call('r', 'show.interfaces')&.first&.fetch('state') == 'up' }
    @lab.rip4r_sim('s', 'eth1', '10.0.12.2/24')
  end

  def teardown
    @lab&.stop
  end

  def post(path, body = {})
    code, answer = @lab.sim('s', 'POST', path, body)
    assert_equal 200, code, "#{path}: #{answer}"
    answer
  end

  def bad(address) = @lab.call('r', 'show.neighbors')&.find { _1['address'] == address }&.fetch('bad_messages')
  def received = @lab.call('r', 'show.interfaces').first['counters'].fetch('received', 0)

  # A neighbor's routes reach rip4rd's kernel, and rip4rd's reach the
  # neighbor; poison takes them out of the kernel, and stopping the script
  # brings them back.
  def test_a_neighbor_its_routes_and_poison
    post('/api/neighbor', 'routes' => [{ 'prefix' => P, 'metric' => 2 }], 'timers' => { 'update' => 5 })
    eventually(15, "#{P} in rip4rd's kernel") { @lab.rip_routes('r').find { _1[0] == P }&.at(3) == '10.0.12.2' }
    assert_equal 3, @lab.call('r', 'show.routes', 'prefix' => P).first['metric']
    eventually(15, "the sim's neighbor learning 10.9.0.0/16") do
      @lab.sim('s', 'GET', '/api/status')[1].dig('neighbor', 'routes')&.any? { _1['prefix'] == '10.9.0.0/16' }
    end
    post('/api/behave', 'name' => 'poison', 'after' => 0, 'period' => 2)
    eventually(5, "#{P} out of rip4rd's kernel") { @lab.rip_routes('r').none? { _1[0] == P } }
    assert_equal 16, @lab.call('r', 'show.routes', 'prefix' => P).first['metric']
    post('/api/stop', 'script' => true)
    eventually(15, "#{P} back in rip4rd's kernel") { @lab.rip_routes('r').any? { _1[0] == P } }
  end

  # From port 1520, and from a forged source off the link through a raw
  # socket: rip4rd sees each and names it.
  def test_faults_from_another_port_and_a_forged_source
    a = post('/api/fault', 'case' => 'not_from_rip_port')
    assert_equal ['discard', 1520], a.values_at('action', 'source_port')
    eventually(5, 'not_from_rip_port on 10.0.12.2') { bad('10.0.12.2') == { 'not_from_rip_port' => 1 } }
    a = post('/api/fault', 'case' => 'source_not_connected')
    assert_equal '10.9.9.2', a['source']
    eventually(5, 'source_not_connected on 10.9.9.2') { bad('10.9.9.2') == { 'source_not_connected' => 1 } }
    post('/api/fault', 'case' => 'bad_metric', 'to' => '10.0.12.1')
    eventually(5, 'bad_metric') do
      @lab.call('r', 'show.neighbors').find { _1['address'] == '10.0.12.2' }['bad_entries'] == { 'bad_metric' => 1 }
    end
    assert_nil @lab.call('r', 'show.routes', 'prefix' => '10.3.0.0/16').first
    assert_equal 1, @lab.call('r', 'show.routes', 'prefix' => '10.1.0.0/16').first['metric'] - 1
  end

  # Measured: the receiver's kernel drops a message whose source is its
  # own address, so source_is_own never reaches rip4rd over the wire; and
  # with its reverse-path filter on, strict or loose, one from a source
  # off the link too. Each is sent between two that arrive.
  def test_what_the_receivers_kernel_drops
    dropped = lambda do |body|
      before = received
      post('/api/fault', 'case' => 'not_from_rip_port')
      eventually(5, 'the fault before it received') { received == before + 1 }
      post('/api/fault', body)
      post('/api/fault', 'case' => 'not_from_rip_port')
      eventually(5, 'the fault after it received') { received >= before + 2 }
      received == before + 2
    end
    assert dropped.call('case' => 'source_is_own', 'to' => '10.0.12.1'), 'source_is_own'
    [1, 2].each do |mode|
      @lab.rp_filter('r', 'eth1', mode)
      assert dropped.call('case' => 'source_not_connected'), "rp_filter #{mode}"
    end
    @lab.rp_filter('r', 'eth1', 0)
    refute dropped.call('case' => 'source_not_connected'), 'rp_filter 0: it arrives'
  end
end
