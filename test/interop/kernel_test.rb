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
require 'rbconfig'
require 'tmpdir'
require 'fileutils'
require 'rip4r'
require 'rip/daemon/client'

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
  self.test_order = :defined

  ROOT = File.expand_path('../..', __dir__)
  NS = { 'x' => 'rip4r-k-x', 'y' => 'rip4r-k-y' }.freeze
  TIMERS = { 'update' => 5, 'timeout' => 15, 'garbage' => 10 }.freeze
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

  class Lab
    def initialize
      @dir = Dir.mktmpdir('rip4r-kernel')
      @pids = {}
    end

    def start
      cleanup
      NS.each_value { sh "ip netns add #{_1}" }
      sh "ip link add eth1 netns #{NS['x']} type veth peer name eth1 netns #{NS['y']}"
      sh "ip -n #{NS['x']} addr add 10.0.12.1/24 dev eth1"
      sh "ip -n #{NS['y']} addr add 10.0.12.2/24 dev eth1"
      NS.each_value { |ns| %w[lo eth1].each { sh "ip -n #{ns} link set #{_1} up" } }
      sh "ip -n #{NS['y']} route add 10.8.0.0/16 via 10.0.12.1 proto static metric 120"
      sh "ip -n #{NS['y']} route add 10.7.0.0/16 via 10.0.12.1 proto ospf metric 110"
      sh "ip -n #{NS['y']} route add 10.6.0.0/16 via 10.0.12.1 proto rip metric 120"
      rip4rd('x')
      rip4rd('y')
      self
    end

    def rip4rd(name)
      file = File.join(@dir, "#{name}.yml")
      File.write(file, JSON.generate(FILES[name].merge('socket' => socket(name), 'timers' => TIMERS)))
      @pids[name] = Process.spawn('ip', 'netns', 'exec', NS[name], RbConfig.ruby, "#{ROOT}/exe/rip4rd", '-f', file,
                                  '--log', log_path(name), out: File::NULL, err: File::NULL)
    end

    def stop_rip4rd(name)
      pid = @pids.delete(name) or return
      Process.kill('TERM', pid)
      Process.wait(pid)
    rescue Errno::ESRCH, Errno::ECHILD
      nil
    end

    # y's kernel table: [prefix, protocol, metric, gateway], as ip -j says.
    def routes(name = 'y')
      out = IO.popen(['ip', '-n', NS[name], '-j', 'route', 'show'], &:read)
      JSON.parse(out).reject { _1['protocol'] == 'kernel' }
          .map { [_1['dst'], _1['protocol'], _1['metric'] || 0, _1['gateway']] }.sort
    end

    def socket(name) = File.join(@dir, "#{name}.sock")
    def log_path(name) = File.join(@dir, "#{name}.log")
    def log(name) = File.exist?(log_path(name)) ? File.read(log_path(name)) : ''

    def call(name, method, params = {})
      client = RIP::Daemon::Client.new(socket(name))
      client.call(method, params)
    rescue RIP::Daemon::Client::Error
      nil
    ensure
      client&.close
    end

    def stop
      @pids.keys.each { stop_rip4rd(_1) }
      cleanup
      FileUtils.rm_rf(@dir)
    end

    def cleanup
      NS.each_value { system("ip netns del #{_1} 2> /dev/null") }
    end

    def sh(cmd)
      system(cmd, exception: true)
    end
  end

  STATIC = ['10.8.0.0/16', 'static', 120, '10.0.12.1'].freeze
  OSPF = ['10.7.0.0/16', 'ospf', 110, '10.0.12.1'].freeze

  def setup
    why = ('needs root for network namespaces and the kernel' unless Process.uid.zero?) ||
          ('needs iproute2' unless system('which ip > /dev/null'))
    if why
      ENV['RIP4R_REQUIRE_FRR'] ? flunk("RIP4R_REQUIRE_FRR is set: #{why}") : omit(why)
    end
    self.class.lab ||= Lab.new.start
    @lab = self.class.lab
  end

  def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def eventually(seconds, what)
    deadline = now + seconds
    until (v = yield)
      flunk("#{what}, not within #{seconds} s\n#{@lab.routes.inspect}\nx: #{@lab.log('x')}\ny: #{@lab.log('y')}") if now > deadline
      sleep 0.2
    end
    v
  end

  def rip_routes = @lab.routes.select { _1[1] == 'rip' }

  # Ours in at 120 beside OSPF's; the static at our metric left alone,
  # and show.routes says why ours is not there.
  def test_1_ours_go_in_and_the_others_stay
    eventually(20, 'y installing 10.9.0.0/16 and 10.7.0.0/16') do
      rip_routes.map(&:first).include?('10.9.0.0/16') && rip_routes.map(&:first).include?('10.7.0.0/16')
    end
    assert_include @lab.routes, ['10.9.0.0/16', 'rip', 120, '10.0.12.1']
    assert_include @lab.routes, ['10.7.0.0/16', 'rip', 120, '10.0.12.1']
    assert_include @lab.routes, OSPF
    assert_include @lab.routes, STATIC
    assert_equal [STATIC], @lab.routes.select { _1[0] == '10.8.0.0/16' }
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
    assert_equal [OSPF, STATIC].sort, @lab.routes
    @lab.rip4rd('y')
    eventually(20, 'y installing 10.9.0.0/16 again') { rip_routes.size == 2 }
  end

  # x stops: y's routes time out and leave its kernel; the others stay.
  def test_4_routes_that_time_out_leave_the_kernel
    eventually(20, 'y installing 10.9.0.0/16') { rip_routes.size == 2 }
    @lab.stop_rip4rd('x')
    eventually(25, 'y deleting its routes when they time out') { rip_routes.empty? }
    assert_equal [OSPF, STATIC].sort, @lab.routes
  end
end
