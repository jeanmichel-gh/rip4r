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
require 'rip/runtime/clock'
require 'rip/runtime/scheduler'
require 'rip/sim/http'

# rip4r-sim's HTTP rules through #handle, with no socket.
class SimHttp_Test < Test::Unit::TestCase
  include RIP

  class Wire
    def open(*, **) = true
    def release(*) = nil
    def deliver(*, **); end
    def craft(*, **); end
  end

  POST = { 'x-rip4r' => 'routescope' }.freeze

  def setup
    clock = Runtime::ManualClock.new
    inj = Sim::Injector.new(wire: Wire.new, scheduler: Runtime::Scheduler.new(clock), interface: 'eth1',
                            address: '10.0.12.2/24')
    @calls = 0
    @http = Sim::Http.new(inj, on_loop: lambda { |&b|
      @calls += 1
      b.call
    })
  end

  def test_index
    s, a = @http.handle('GET', '/')
    assert_equal 200, s
    assert_equal 'X-RIP4R: routescope', a[:post_header]
    assert_equal %w[/api/behave /api/fault /api/neighbor /api/routes /api/send /api/stop], a[:actions].keys
    assert_equal %w[/api/catalog /api/events /api/received /api/sent /api/status], a[:reads]
  end

  def test_reads_run_on_the_loop
    %w[/api/status /api/sent /api/received /api/catalog /api/events?since=0].each do |path|
      assert_equal 200, @http.handle('GET', path)[0], path
    end
    assert_equal 5, @calls
  end

  # routescope docs/design/rip.md, "The injector": without the header,
  # 403, and the injector is not called.
  def test_a_post_needs_the_header
    s, a = @http.handle('POST', '/api/neighbor', {}, '{}')
    assert_equal 403, s
    assert_match(/X-RIP4R: routescope/, a[:error])
    assert_equal 403, @http.handle('POST', '/api/fault', { 'x-rip4r' => 'other' }, '{"case":"bad_metric"}')[0]
    assert_equal 0, @calls
  end

  def test_actions
    s, a = @http.handle('POST', '/api/neighbor', POST, '{"routes":["10.5.0.0/16"]}')
    assert_equal [200, 'eth1'], [s, a[:interface]]
    assert_equal 409, @http.handle('POST', '/api/neighbor', POST, '{}')[0]
    assert_equal 200, @http.handle('POST', '/api/routes', POST, '{"withdraw":["10.5.0.0/16"]}')[0]
    assert_equal 200, @http.handle('POST', '/api/behave', POST, '{"name":"silent"}')[0]
    assert_equal 200, @http.handle('POST', '/api/fault', POST, '{"case":"bad_metric"}')[0]
    assert_equal 200, @http.handle('POST', '/api/send', POST, '{"command":"request","entries":[{"afi":0,"metric":16}]}')[0]
    assert_equal 200, @http.handle('POST', '/api/stop', POST, '')[0]
  end

  def test_wrong_method_path_and_body
    assert_equal 405, @http.handle('POST', '/api/status', POST)[0]
    assert_equal 405, @http.handle('GET', '/api/send')[0]
    assert_equal 404, @http.handle('GET', '/api/nope')[0]
    assert_equal 400, @http.handle('POST', '/api/send', POST, 'not json')[0]
    assert_equal 400, @http.handle('POST', '/api/send', POST, '[1]')[0]
    assert_equal 400, @http.handle('POST', '/api/send', POST, '{"ttl":"x"}')[0]
    assert_equal 400, @http.handle('POST', '/api/fault', POST, '{"case":"hop_limit_not_255"}')[0]
  end
end
