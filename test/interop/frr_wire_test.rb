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
require 'json'
require 'timeout'
require_relative '../../rip4r'
require_relative '../support/rip4rd_lab'

# rip4rd's wire check against FRR's ripd, both ways (routescope
# docs/design/rip.md, the interop tier's Wire gate; protocol-conventions.md
# amendment 1, stage 1). rip4rd in one namespace, FRR in the other:
#
#   us eth1 10.0.12.1 --- 10.0.12.2 eth1 frr ext0 198.51.100.1/24
#
# Root and FRR: see test/support/frr_rip.rb. The codec's own check,
# without rip4rd, is frr_codec_test.rb.
module FrrWire
  US = { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } } }.freeze
  TIMERS = 'timers basic 5 15 10'

  # The two namespaces and their link; FRR's ext0, a network of its own.
  def self.lab(prefix, ext)
    Rip4rdLab.new(prefix).namespaces('us', 'frr').tap do |lab|
      lab.link('us', 'eth1', '10.0.12.1/24', 'frr', 'eth1', '10.0.12.2/24')
      lab.ip('frr', 'link add ext0 type dummy')
      lab.ip('frr', "addr add #{ext} dev ext0")
      lab.ip('frr', 'link set ext0 up')
    end
  end

  def us_route(prefix) = @lab.call('us', 'show.routes', 'prefix' => prefix)&.first
  def kernel(name, prefix) = @lab.rip_routes(name).find { _1[0] == prefix }
end

# RIP-2: routes and their metrics, learned both ways, a next hop other
# than the sender, and both ways withdrawn at metric 16.
class FrrWire_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting
  include FrrWire
  self.test_order = :defined

  class << self
    attr_accessor :lab

    def shutdown
      lab&.stop
    end
  end

  def setup
    Rip4rdLab.need(self, frr: true)
    self.class.lab ||= FrrWire.lab('rip4r-w', '198.51.100.1/24').tap do |lab|
      # FRR's next hop: a kernel route through 10.0.12.3, on the link
      # but neither router, redistributed (RFC 2453 4.4).
      lab.ip('frr', 'route add 10.5.0.0/16 via 10.0.12.3')
      lab.rip4rd('us', US.merge('redistribute' => [{ 'prefix' => '10.9.0.0/16', 'metric' => 2 }]))
      lab.frr('frr', ['router rip', 'network eth1', 'network ext0', 'passive-interface ext0', 'redistribute kernel',
                      FrrWire::TIMERS])
    end
    @lab = self.class.lab
  end

  def test_1_each_learns_the_others_routes_with_their_metrics
    r = eventually(20, 'FRR learning 10.9.0.0/16') { @lab.frr_route('frr', '10.9.0.0/16') }
    assert_equal [3, '10.0.12.1'], [r['metric'], r['nexthops'][0]['ip']]
    eventually(10, "10.9.0.0/16 in FRR's kernel") { kernel('frr', '10.9.0.0/16')&.at(3) == '10.0.12.1' }
    r = eventually(20, 'us learning 198.51.100.0/24') { us_route('198.51.100.0/24') }
    assert_equal [2, '10.0.12.2', '10.0.12.2'], r.values_at('metric', 'next_hop', 'from')
    eventually(10, '198.51.100.0/24 in our kernel') { kernel('us', '198.51.100.0/24')&.at(3) == '10.0.12.2' }
  end

  # FRR names 10.0.12.3 as the next hop; rip4rd sends through it, not
  # through FRR.
  def test_2_a_next_hop_other_than_the_sender
    r = eventually(20, 'us learning 10.5.0.0/16') { us_route('10.5.0.0/16') }
    assert_equal ['10.0.12.3', '10.0.12.2'], r.values_at('next_hop', 'from')
    eventually(10, '10.5.0.0/16 via 10.0.12.3 in our kernel') { kernel('us', '10.5.0.0/16')&.at(3) == '10.0.12.3' }
  end

  # Withdrawn at 16 both ways, before a timeout (15 s here) could do it.
  def test_3_withdrawn_at_16_both_ways
    eventually(20, 'FRR learning 10.9.0.0/16') { @lab.frr_route('frr', '10.9.0.0/16') }
    @lab.call('us', 'config.load', 'lines' => ['delete redistribute 10.9.0.0/16'])
    t = now
    assert @lab.call('us', 'config.commit')['ok']
    eventually(10, 'FRR dropping 10.9.0.0/16') { @lab.frr_route('frr', '10.9.0.0/16').nil? }
    eventually(5, "10.9.0.0/16 out of FRR's kernel") { kernel('frr', '10.9.0.0/16').nil? }
    assert_operator now - t, :<, 10, 'withdrawn, not timed out'

    eventually(20, 'us learning 198.51.100.0/24') { us_route('198.51.100.0/24')&.fetch('metric') == 2 }
    @lab.ip('frr', 'link set ext0 down')
    t = now
    r = eventually(10, 'us hearing 198.51.100.0/24 at 16') { us_route('198.51.100.0/24')&.then { _1 if _1['metric'] == 16 } }
    assert_operator now - t, :<, 10, 'withdrawn, not timed out'
    assert_equal 'garbage', r['timer']
    eventually(5, '198.51.100.0/24 out of our kernel') { kernel('us', '198.51.100.0/24').nil? }
  end
end

# RIP-1 across a classful boundary (RFC 2453 3.7): on a link in 10.0.0.0,
# rip4rd sends its subnet 172.16.5.0/24 as the natural network
# 172.16.0.0, and reads FRR's 172.20.0.0, which carries no mask, as /16.
#
# FRR's network is at its natural mask, 172.20.0.0/16. Measured with FRR
# 10.5.1 (2026-12-14): ripd sends no summary of a subnet of another
# network over RIP-1; its log says "RIPv1 mask check, 172.20.1.0/24
# considered for output" and nothing more, where 3.7 asks for the network
# as a whole.
class FrrRip1_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting
  include FrrWire

  def setup
    Rip4rdLab.need(self, frr: true)
    @lab = FrrWire.lab('rip4r-v', '172.20.0.1/16')
    @lab.rip4rd('us', { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'send' => 'rip1' } },
                        'redistribute' => [{ 'prefix' => '172.16.5.0/24' }] })
    @lab.frr('frr', ['router rip', 'version 1', 'network eth1', 'network ext0', 'passive-interface ext0', FrrWire::TIMERS])
  end

  def teardown
    @lab&.stop
  end

  def test_each_learns_the_others_natural_network
    r = eventually(20, 'FRR learning 172.16.0.0/16') { @lab.frr_route('frr', '172.16.0.0/16') }
    assert_equal [2, '10.0.12.1'], [r['metric'], r['nexthops'][0]['ip']]
    assert_nil @lab.frr_route('frr', '172.16.5.0/24')
    r = eventually(20, 'us learning 172.20.0.0/16') { us_route('172.20.0.0/16') }
    assert_equal [2, '10.0.12.2'], r.values_at('metric', 'next_hop')
    assert_equal [1], @lab.call('us', 'show.neighbors').map { _1['version'] }.uniq, 'FRR sends RIP-1'
  end
end

# A whole table request answered both ways (RFC 2453 3.9.1), seen in a
# capture in our namespace: each answer goes to the asker alone, where
# the regular updates go to 224.0.0.9. rip4rd starts first, so FRR's
# request at its start reaches it; then rip4rd starts again, and its
# request reaches FRR.
class FrrRequest_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting
  include FrrWire

  ROOT = File.expand_path('../..', __dir__)

  def setup
    Rip4rdLab.need(self, frr: true)
    @lab = FrrWire.lab('rip4r-q', '198.51.100.1/24')
    @io = IO.popen(['ip', 'netns', 'exec', @lab.ns('us'), RbConfig.ruby, "#{ROOT}/exe/rip4r", 'capture', '-i', 'eth1'],
                   err: File::NULL)
    Timeout.timeout(10) { assert_include @io.gets.to_s, '"capture"' }
    @packets = Queue.new
    @reader = Thread.new { @io.each_line { |l| (p = JSON.parse(l)['packet']) && @packets << p } }
  end

  def teardown
    Process.kill('TERM', @io.pid) if @io
    @reader&.join(2)
    @io&.close
    @lab&.stop
  end

  # The responses sent to one address, with the prefixes they carry.
  def answers(from, to)
    @seen.select { _1['fields'][1]['show'] == "#{from} > #{to}" && _1['summary'].include?('Response') }
         .flat_map { |p| p['fields'][3]['children'].select { _1['name'] == 'RIP-2 entry' } }
         .map { |e| e['children'].find { _1['name'] == 'address' }['show'] }
  end

  def test_each_answers_the_others_request
    @lab.rip4rd('us', US.merge('redistribute' => [{ 'prefix' => '10.9.0.0/16' }]))
    eventually(10, 'us up') { @lab.call('us', 'show.interfaces')&.first&.fetch('state') == 'up' }
    @lab.frr('frr', ['router rip', 'network eth1', 'network ext0', 'passive-interface ext0', FrrWire::TIMERS])
    eventually(20, 'FRR learning 10.9.0.0/16') { @lab.frr_route('frr', '10.9.0.0/16') }
    @lab.stop_rip4rd('us')
    @lab.rip4rd('us', US)
    eventually(20, 'us learning 198.51.100.0/24') { us_route('198.51.100.0/24') }
    @seen = []
    # The capture prints a moment after the routers act on a packet.
    eventually(5, "FRR's answer in the capture") do
      @seen << @packets.pop until @packets.empty?
      answers('10.0.12.2', '10.0.12.1').include?('198.51.100.0')
    end
    asked = @seen.select { _1['summary'] == 'RIPv2, Request, length: 24' }.map { _1['fields'][1]['show'] }
    assert_include asked, '10.0.12.2 > 224.0.0.9', "FRR's request"
    assert_include asked, '10.0.12.1 > 224.0.0.9', 'our request'
    assert_include answers('10.0.12.1', '10.0.12.2'), '10.9.0.0', "rip4rd's answer to FRR"
  end
end
