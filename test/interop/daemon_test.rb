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
require 'rip4r'
require 'rip/daemon/client'

# Three rip4rd in network namespaces, on UDP port 520, as root:
#
#   b eth1 10.0.12.2 --- 10.0.12.1 eth1  a  eth2 10.0.13.1 --- 10.0.13.3 eth1 c
#   10.9.0.0/16                                                 192.168.7.0/24
#
# b and a speak RIP-2 to 224.0.0.9; c sends RIP-1 to its subnet's
# broadcast. a's eth2 is made after a starts, as containerlab adds a
# container's links after it starts, so a opens it on a later try.
# Lab timers: update 5 s, timeout 15 s, garbage 10 s.
#
# It needs no FRR, but it is root's tier: it omits without root, unless
# RIP4R_REQUIRE_FRR is set, as in CI, and then it fails.
class Daemon_Interop_Test < Test::Unit::TestCase
  self.test_order = :defined

  ROOT = File.expand_path('../..', __dir__)
  NS = %w[a b c].to_h { [_1, "rip4r-d-#{_1}"] }.freeze
  TIMERS = { 'update' => 5, 'timeout' => 15, 'garbage' => 10 }.freeze
  FILES = {
    'a' => { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' }, 'eth2' => { 'address' => '10.0.13.1/24' } } },
    'b' => { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.2/24' } },
             'redistribute' => [{ 'prefix' => '10.9.0.0/16', 'metric' => 1 }] },
    'c' => { 'interfaces' => { 'eth1' => { 'address' => '10.0.13.3/24', 'send' => 'rip1' } },
             'redistribute' => [{ 'prefix' => '192.168.7.0/24', 'metric' => 1 }] }
  }.freeze

  class << self
    attr_accessor :lab

    def shutdown
      lab&.stop
    end
  end

  # The namespaces, their links and their rip4rd.
  class Lab
    attr_reader :dir

    def initialize
      @dir = Dir.mktmpdir('rip4r-daemons')
      @pids = {}
    end

    def start
      cleanup
      NS.each_value { sh "ip netns add #{_1}" }
      sh "ip link add eth1 netns #{NS['a']} type veth peer name eth1 netns #{NS['b']}"
      sh "ip -n #{NS['a']} addr add 10.0.12.1/24 dev eth1"
      sh "ip -n #{NS['b']} addr add 10.0.12.2/24 dev eth1"
      %w[a b c].each { sh "ip -n #{NS[_1]} link set lo up" }
      %w[a b].each { sh "ip -n #{NS[_1]} link set eth1 up" }
      %w[a b c].each { rip4rd(_1) }
      self
    end

    # a's second link, made late, once.
    def link_a_c
      return if @linked

      @linked = true
      sh "ip link add eth2 netns #{NS['a']} type veth peer name eth1 netns #{NS['c']}"
      sh "ip -n #{NS['a']} addr add 10.0.13.1/24 dev eth2"
      sh "ip -n #{NS['c']} addr add 10.0.13.3/24 dev eth1"
      sh "ip -n #{NS['a']} link set eth2 up"
      sh "ip -n #{NS['c']} link set eth1 up"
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

    def socket(name) = File.join(@dir, "#{name}.sock")
    def log_path(name) = File.join(@dir, "#{name}.log")
    def log(name) = File.exist?(log_path(name)) ? File.read(log_path(name)) : ''

    def client(name)
      RIP::Daemon::Client.new(socket(name))
    end

    def stop
      @pids.each_key.to_a.each { stop_rip4rd(_1) }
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

  def setup
    why = ('needs root for network namespaces and port 520' unless Process.uid.zero?) ||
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
      flunk("#{what}, not within #{seconds} s\n#{%w[a b c].map { "#{_1}: #{@lab.log(_1)}" }.join("\n")}") if now > deadline
      sleep 0.2
    end
    v
  end

  # One connection a call, closed: the API keeps at most 32.
  def call(name, method, params = {})
    client = @lab.client(name)
    client.call(method, params)
  rescue RIP::Daemon::Client::Error
    nil
  ensure
    client&.close
  end

  def route(name, prefix)
    call(name, 'show.routes', 'prefix' => prefix)&.first
  end

  def test_1_a_opens_eth2_once_it_is_there
    eventually(10, 'a answering') { call('a', 'api.info') }
    i = call('a', 'show.interfaces')
    assert_equal [%w[eth1 up], %w[eth2 waiting]], i.map { _1.values_at('name', 'state') }
    @lab.link_a_c
    eventually(5, 'a opening eth2') { call('a', 'show.interfaces')&.all? { _1['state'] == 'up' } }
    assert_match(/eth2 opened/, @lab.log('a'))
  end

  # b's route reaches c through a, and c's RIP-1 route reaches b: RIP-2
  # multicast, a subnet broadcast and unicast answers, each on its own
  # interface's socket.
  def test_2_the_three_converge
    @lab.link_a_c
    r = eventually(20, 'c learning 10.9.0.0/16') { route('c', '10.9.0.0/16') }
    assert_equal [3, '10.0.13.1', 'eth1'], r.values_at('metric', 'next_hop', 'interface')
    r = eventually(20, 'b learning 192.168.7.0/24') { route('b', '192.168.7.0/24') }
    assert_equal [3, '10.0.12.1', 'eth1'], r.values_at('metric', 'next_hop', 'interface')
    # c answers a's RIP-2 request in RIP-2; its regular updates are RIP-1
    # broadcasts, so version is 1 once one has reached a.
    eventually(10, 'a hearing a RIP-1 update from c') do
      call('a', 'show.neighbors')&.find { _1['address'] == '10.0.13.3' }&.then { _1['version'] == 1 }
    end
    n = call('a', 'show.neighbors').to_h { [_1['address'], _1.values_at('interface', 'version', 'bad_messages')] }
    assert_equal({ '10.0.12.2' => ['eth1', 2, {}], '10.0.13.3' => ['eth2', 1, {}] }, n)
    assert_not_include call('a', 'show.neighbors').map { _1['address'] }, '10.0.12.1', 'a hears not its own'
  end

  # b stops: a's route times out after 15 s, and c hears it go at once
  # in a's triggered update.
  def test_3_b_stops_and_its_route_goes
    @lab.link_a_c
    eventually(20, 'c learning 10.9.0.0/16') { route('c', '10.9.0.0/16') }
    @lab.stop_rip4rd('b')
    r = eventually(25, 'c hearing 10.9.0.0/16 go') { route('c', '10.9.0.0/16')&.then { _1['metric'] == 16 && _1 } }
    assert_equal 'garbage', r['timer']
    eventually(15, 'c removing 10.9.0.0/16') { route('c', '10.9.0.0/16').nil? }
  end
end
