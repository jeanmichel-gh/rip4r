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
require 'open3'
require 'rbconfig'
require 'rip4r'
require 'rip/daemon/runner'
require 'rip/daemon/api'
require 'rip/daemon/client'

# The API on a real abstract socket, its Runner started on the
# monotonic clock: the client, a stream of events, two clients at once,
# a second API on the same name, and the rip4r-cli program. rip4rd
# itself comes with the sockets (rip.md, step 4b); here the router hears
# through Runner#push_packet, as a socket thread will.
class Api_Socket_Test < Test::Unit::TestCase
  include RIP

  ROOT = File.expand_path('../..', __dir__)
  PEER = '10.0.12.2'

  class Wire
    attr_reader :count

    def initialize = @count = 0
    def deliver(*, **) = @count += 1
  end

  def setup
    @name = "rip4rd-test-#{Process.pid}-#{rand(1 << 30)}"
    config = Daemon::Config.new('socket' => "@#{@name}",
                                'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'password' => 'secret' } })
    @runner = Daemon::Runner.new(transport: Wire.new, config: config).start
    @runner.on_loop(&:start)
    @api = Daemon::Api.new(@runner, path: Daemon::Config.socket_path(config.socket), keepalive: 0.2).start
    @client = Daemon::Client.new("@#{@name}")
  end

  def teardown
    @client&.close
    @api&.stop
    @runner&.stop
  end

  def hear(prefix)
    m = Message.new(command: :response, auth: { type: :password, password: 'secret' },
                    entries: [{ prefix: prefix, metric: 1 }])
    @runner.push_packet(m.encode, interface: 'eth1', source: PEER, port: 520)
  end

  # Waits for the block to be true, up to five seconds.
  def eventually
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5
    until (v = yield)
      raise 'timed out' if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      Thread.pass
    end
    v
  end

  def test_calls_on_the_socket
    hear('10.9.0.0/16')
    r = eventually { @client.call('show.routes', 'prefix' => '10.9.0.0/16').first }
    assert_equal [2, PEER, 'timeout'], r.values_at('metric', 'next_hop', 'timer')
    assert_operator r['expires_in'], :>, 170
    assert_equal [PEER], @client.call('show.neighbors').map { _1['address'] }
    assert_equal 'redacted', @client.call('show.configuration')['interfaces']['eth1']['password']
    assert_include @client.call('api.info')['methods'], 'clear.routes'
    assert_raise_message(/unknown method "show\.foo"/) { @client.call('show.foo') }
  end

  def test_a_stream_of_events
    seen = []
    Thread.new { eventually { @api.instance_variable_get(:@clients).any? } && hear('10.9.0.0/16') }
    Daemon::Client.new("@#{@name}").stream('events.subscribe', 'kinds' => %w[route neighbor], 'since' => 0) do |line|
      seen << line
      !seen.any? { _1.dig('event', 'kind') == 'route' && _1.dig('event', 'data', 'prefix') == '10.9.0.0/16' }
    end
    assert_equal %w[route neighbor], seen.first.dig('result', 'kinds')
    route = seen.map { _1['event'] }.compact.find { _1['kind'] == 'route' && _1['data']['prefix'] == '10.9.0.0/16' }
    assert_equal ['info', PEER, 'add'], route.values_at('level', 'peer').push(route['data']['event'])
  end

  def test_a_second_api_on_the_name_is_refused
    other = Daemon::Api.new(@runner, path: "\0#{@name}")
    assert_raise_message(/another rip4rd answers on @#{@name}/) { other.start }
  end

  def test_a_bad_line_is_answered_and_the_api_goes_on
    sock = UNIXSocket.new("\0#{@name}")
    sock.write("not json\n")
    assert_match(/bad JSON/, JSON.parse(sock.gets)['error'])
    sock.write("[1]\n")
    assert_match(/object/, JSON.parse(sock.gets)['error'])
    sock.close
    assert_equal RIP::VERSION, @client.call('api.info')['version']
  end

  def cli(*args)
    Open3.capture3(RbConfig.ruby, "#{ROOT}/exe/rip4r-cli", '-s', "@#{@name}", *args)
  end

  def test_the_cli_program
    hear('10.9.0.0/16')
    eventually { @client.call('show.routes', 'prefix' => '10.9.0.0/16').any? }
    out, err, status = cli('show.routes', 'prefix=10.9.0.0/16')
    assert status.success?, err
    assert_equal [['10.9.0.0/16', 2]], JSON.parse(out).map { _1.values_at('prefix', 'metric') }
    out, = cli('--pretty', 'clear.routes')
    assert_equal "{\n  \"dropped\": 1\n}\n", out
    _, err, status = cli('show.foo')
    assert_equal [1, true], [status.exitstatus, err.start_with?('rip4r-cli: unknown method "show.foo"')]
  end
end
