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
require 'rip4r'
require 'rip/daemon/runner'
require 'rip/daemon/api'

# The API's methods, on a Runner that is not started, so each call runs
# inline on a manual clock. The socket and the stream are in
# test/functional/api_test.rb.
class Api_Test < Test::Unit::TestCase
  include RIP

  class Wire
    def deliver(*, **); end
  end

  def setup
    config = Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'password' => 'secret' } })
    @runner = Daemon::Runner.new(transport: Wire.new, clock: Runtime::ManualClock.new, random: Random.new(1),
                                 config: config)
    @runner.core.start
    @api = Daemon::Api.new(@runner, path: "\0rip4rd-unit")
  end

  def call(method, params = {})
    JSON.parse(JSON.generate(@api.handle('id' => 1, 'method' => method, 'params' => params)))
  end

  def hear(prefix, source: '10.0.12.2')
    m = Message.new(command: :response, auth: { type: :password, password: 'secret' },
                    entries: [{ prefix: prefix, metric: 1 }])
    @runner.core.receive(m.encode, interface: 'eth1', source: source)
  end

  # routescope's contract reads these (routescope
  # docs/design/api-contract.md).
  def test_api_info_for_routescopes_contract
    r = call('api.info')['result']
    assert_equal %w[api.info clear.routes config.changed config.commit config.compare config.discard config.history
                    config.load config.replace config.rollback events.subscribe events.unsubscribe show.configuration
                    show.counters show.interfaces show.kernel show.neighbors show.routes], r['methods']
    assert_equal %w[route finding neighbor config kernel security overflow], r['event_kinds']
    assert_equal [RIP::VERSION, 1], r.values_at('version', 'api')
    assert_kind_of Integer, r['event_seq']
  end

  def test_show_routes_all_or_one
    hear('10.9.0.0/16')
    hear('10.8.0.0/16')
    assert_equal %w[10.0.12.0/24 10.8.0.0/16 10.9.0.0/16], call('show.routes')['result'].map { _1['prefix'] }
    r = call('show.routes', 'prefix' => '10.9.0.0/16')['result']
    assert_equal [['10.9.0.0/16', 2, '10.0.12.2', 'timeout']], r.map { _1.values_at('prefix', 'metric', 'next_hop', 'timer') }
  end

  def test_show_neighbors_and_interfaces
    hear('10.9.0.0/16')
    assert_equal [['10.0.12.2', 'eth1', 2]], call('show.neighbors')['result'].map { _1.values_at('address', 'interface', 'version') }
    assert_equal [], call('show.neighbors', 'interface' => 'eth2')['result']
    assert_equal [['eth1', 'password']], call('show.interfaces')['result'].map { _1.values_at('name', 'auth') }
  end

  def test_show_kernel_without_a_kernel
    assert_equal({ 'install' => false }, call('show.kernel')['result'])
  end

  def test_show_configuration_masks_the_password
    r = call('show.configuration')['result']
    assert_equal 'redacted', r['interfaces']['eth1']['password']
    assert_not_include JSON.generate(r), 'secret'
  end

  # The candidate through the API, as routescope's Config pane drives
  # bgp4rd's: set lines out, edited, compared, checked and committed.
  def test_config_methods
    set = call('show.configuration', 'format' => 'set')['result']
    assert_include set.lines, "set interfaces eth1 password redacted\n"
    lines = set.lines.map(&:chomp) + ['set interfaces eth1 cost 2']
    assert_equal({ 'errors' => [] }, call('config.replace', 'lines' => lines)['result'])
    assert_equal true, call('config.changed')['result']
    assert_equal ['set interfaces eth1 cost 2'], call('config.compare')['result']
    assert_equal true, call('config.commit', 'check' => true)['result']['ok']
    assert_equal ['set interfaces eth1 cost 2'], call('config.commit', 'comment' => 'cost')['result']['changes']
    assert_equal ['cost'], call('config.history')['result'].map { _1['comment'] }
    assert_equal({ 'rollback' => 1, 'changed' => true }, call('config.rollback', 'number' => 1)['result'])
    assert_equal({ 'discarded' => true, 'changed' => false }, call('config.discard')['result'])
    assert_equal({ 'errors' => ['line 1: "x" is not set or delete'] }, call('config.load', 'lines' => ['x'])['result'])
    assert_equal 'rollback 5 does not exist: this rip4rd has 0 to 1', call('config.rollback', 'number' => 5)['error']
    assert_not_include JSON.generate(call('config.history')), 'secret'
  end

  def test_clear_routes_and_counters
    hear('10.9.0.0/16')
    assert_equal({ 'dropped' => 1 }, call('clear.routes')['result'])
    assert_equal 1, call('show.counters')['result']['received']
  end

  def test_errors_are_answered_not_raised
    assert_match(/unknown method "show.foo"; this rip4rd answers api.info, clear.routes/, call('show.foo')['error'])
    assert_match(/events.subscribe is a stream/, call('events.subscribe')['error'])
    assert_equal({ 'unsubscribed' => false }, call('events.unsubscribe')['result'])
  end
end
