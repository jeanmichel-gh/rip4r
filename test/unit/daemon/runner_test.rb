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
require 'rip/daemon/runner'
require 'rip/daemon/link_watch'

# The Runner's one thread: a packet that raises is counted and logged,
# and the loop goes on.
class Runner_Test < Test::Unit::TestCase
  include RIP

  class Wire
    def deliver(*, **); end
  end

  def setup
    @logged = Queue.new
    config = Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } })
    @runner = Daemon::Runner.new(transport: Wire.new, config: config, logger: ->(l, m) { @logged << [l, m] }).start
  end

  def teardown
    @runner.stop
  end

  def test_a_packet_that_raises_leaves_the_loop_running
    @runner.push_packet(Message.new(command: :response).encode, interface: 'eth9', source: '10.0.12.2', port: 520)
    asked = Thread.new { @runner.on_loop { _1.counters[:receive_errors] } }
    assert asked.join(5), 'the loop stopped'
    assert_equal 1, asked.value
    assert @runner.running?
    level, message = @logged.pop(timeout: 5)
    assert_equal :error, level
    assert_match(/eth9.*ArgumentError: no interface eth9/, message)
  end

  # A transport whose links the test sets, as Udp reads them.
  class LinkWire < Wire
    attr_reader :links

    def initialize
      super
      @links = Hash.new(:running)
    end

    def link(name) = @links[name]
    def open(_name, address:) = address && true
    def release(_name) = nil
  end

  # rip4rd opens its interfaces, then subscribes to link messages. A
  # carrier lost between the two sends no message after the subscribe,
  # and the retry looks only at interfaces still waiting: the watch looks
  # at every link once it has subscribed (found by review, 2026-12-14).
  def test_a_carrier_lost_before_the_watch_subscribes_is_seen
    wire = LinkWire.new
    config = Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } })
    runner = Daemon::Runner.new(transport: wire, config: config, logger: ->(*) {}).start
    runner.on_loop(&:start)
    assert_equal :up, state(runner)
    wire.links['eth1'] = :no_carrier
    watch = Daemon::LinkWatch.new { runner.push_links }.start
    assert_equal :waiting, state(runner)
  ensure
    watch&.stop
    runner&.stop
  end

  def state(runner) = runner.on_loop { |core| core.interfaces.first[:state] }
end
