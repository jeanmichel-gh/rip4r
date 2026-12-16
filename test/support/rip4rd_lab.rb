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

require 'json'
require 'rbconfig'
require 'tmpdir'
require 'fileutils'
require 'open3'
require 'rip/daemon/client'
require_relative 'frr_rip'

# rip4rd in network namespaces, as root, for the root tier's tests that
# need no FRR: namespaces, veth links, a rip4rd in each from a file, its
# API on a file socket (an abstract one stays inside its namespace), and
# the namespace's kernel table as `ip -j route` gives it.
#
#   lab = Rip4rdLab.new('rip4r-k')
#   lab.namespaces('x', 'y')
#   lab.link('x', 'eth1', '10.0.12.1/24', 'y', 'eth1', '10.0.12.2/24')
#   lab.rip4rd('x', 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } })
#   lab.call('x', 'show.routes')
#   lab.frr('f', ['router rip', 'network eth1'])    # FRR's ripd in f's namespace
#   lab.rip4r_sim('s', 'eth1', '10.0.12.3/24')      # rip4r-sim in s's namespace
#   lab.sim('s', 'POST', '/api/neighbor', 'routes' => ['10.5.0.0/16'])
#   lab.stop
#
# FRR runs natively, its daemons under -N with the namespace's name, as
# test/support/frr_rip.rb runs it.
class Rip4rdLab
  ROOT = File.expand_path('../..', __dir__)
  # Lab timers: update, timeout, garbage.
  TIMERS = { 'update' => 5, 'timeout' => 15, 'garbage' => 10 }.freeze

  # Omits the test without root, or without FRR when frr is true, unless
  # RIP4R_REQUIRE_FRR is set, as in CI: then it fails.
  def self.need(test, frr: false)
    why = ('needs root for network namespaces and port 520' unless Process.uid.zero?) ||
          ('needs iproute2' unless system('which ip > /dev/null')) ||
          (frr && FrrRip.available?.last)
    return unless why

    ENV['RIP4R_REQUIRE_FRR'] ? test.flunk("RIP4R_REQUIRE_FRR is set: #{why}") : test.omit(why)
  end

  def initialize(prefix)
    @prefix = prefix
    @dir = Dir.mktmpdir(prefix)
    @pids = {}
    @names = []
    @frr = []
  end

  def ns(name) = "#{@prefix}-#{name}"

  def namespaces(*names)
    @names |= names
    names.each do |n|
      system("ip netns del #{ns(n)} 2> /dev/null")
      sh "ip netns add #{ns(n)}"
      sh "ip -n #{ns(n)} link set lo up"
    end
    self
  end

  # A veth pair from a's interface to b's, with their addresses, up.
  def link(a, a_if, a_address, b, b_if, b_address)
    sh "ip link add #{a_if} netns #{ns(a)} type veth peer name #{b_if} netns #{ns(b)}"
    sh "ip -n #{ns(a)} addr add #{a_address} dev #{a_if}"
    sh "ip -n #{ns(b)} addr add #{b_address} dev #{b_if}"
    sh "ip -n #{ns(a)} link set #{a_if} up"
    sh "ip -n #{ns(b)} link set #{b_if} up"
  end

  # `ip ARGS` in name's namespace.
  def ip(name, args) = sh("ip -n #{ns(name)} #{args}")

  # The reverse-path filter on (strict 1, loose 2) or off (0) for the
  # namespace and an interface: the kernel takes the higher of the two.
  # A source off the link reaches RIP only with it off (measured; Ubuntu
  # turns it on, ospflab has it off).
  def rp_filter(name, interface, mode)
    sh "ip netns exec #{ns(name)} sysctl -qw net.ipv4.conf.all.rp_filter=#{mode} " \
       "net.ipv4.conf.#{interface}.rp_filter=#{mode}"
  end

  # The namespace forwards IPv4, as a router in the middle must.
  def forward(name) = sh("ip netns exec #{ns(name)} sysctl -qw net.ipv4.ip_forward=1")

  # FRR's mgmtd, zebra and ripd in name's namespace, with the lines given
  # in configure mode; waits until ripd lists each interface named by a
  # `network IF` line.
  def frr(name, lines)
    inst = ns(name)
    stop_frr(name) # what a run that failed left
    run = "/var/run/frr/#{inst}"
    etc = "/etc/frr/#{inst}"
    FileUtils.mkdir_p([run, etc])
    File.write(File.join(etc, 'zebra.conf'), "hostname #{name}\n")
    log = File.join(@dir, "#{name}.ripd.log")
    FileUtils.touch(log)
    sh "chown -R frr:frr #{run} #{etc} #{@dir}"
    @frr << name
    [['mgmtd', nil], ['zebra', File.join(etc, 'zebra.conf')], ['ripd', nil]].each do |daemon, conf|
      sh "ip netns exec #{inst} #{FrrRip::FRR}/#{daemon} -N #{inst} -d #{"-f #{conf} " if conf}-i #{run}/#{daemon}.pid"
    end
    FrrRip.configure_kept(["log file #{log} debugging", 'debug rip events', 'debug rip packet', *lines],
                          configure: ->(l) { configure(name, l) }, running: -> { vtysh(name, 'show running-config') })
    ifaces = lines.filter_map { _1[/\Anetwork ([a-z]\S*)\z/, 1] }
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 15
    until ifaces.all? { vtysh(name, 'show ip rip status').include?(_1) }
      raise "#{name}'s ripd did not take its configuration\n#{vtysh(name, 'show running-config')}" \
        if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.2
    end
  end

  # Lines in configure mode, through vtysh.
  def configure(name, lines)
    out, err, st = Open3.capture3('vtysh', '-N', ns(name), '-c', 'configure', *lines.flat_map { ['-c', _1] })
    raise "vtysh failed: #{out}#{err}" unless st.success?
  end

  def vtysh(name, cmd) = Open3.capture3('vtysh', '-N', ns(name), '-c', cmd).first

  # zebra's RIP route to a prefix, as `show ip route PREFIX json` gives
  # it, or nil.
  def frr_route(name, prefix)
    JSON.parse(vtysh(name, "show ip route #{prefix} json")).fetch(prefix, []).find { _1['protocol'] == 'rip' }
  rescue JSON::ParserError
    nil
  end

  def rip4rd(name, file)
    path = File.join(@dir, "#{name}.yml")
    File.write(path, JSON.generate({ 'timers' => TIMERS }.merge(file).merge('socket' => socket(name))))
    @pids[name] = Process.spawn('ip', 'netns', 'exec', ns(name), RbConfig.ruby, "#{ROOT}/exe/rip4rd", '-f', path,
                                '--log', log_path(name), out: File::NULL, err: File::NULL)
  end

  # rip4r-sim in name's namespace, on interface as address, its API on
  # 127.0.0.1:8080 there; answers once the API does.
  def rip4r_sim(name, interface, address)
    path = File.join(@dir, "#{name}.sim.yml")
    File.write(path, JSON.generate('interface' => interface, 'address' => address, 'api' => '127.0.0.1:8080'))
    @pids[name] = Process.spawn('ip', 'netns', 'exec', ns(name), RbConfig.ruby, "#{ROOT}/exe/rip4r-sim", '-f', path,
                                '--log', log_path(name), out: File::NULL, err: File::NULL)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 10
    until sim(name, 'GET', '/api')[0] == 200
      raise "rip4r-sim in #{name} did not answer\n#{log(name)}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.1
    end
  end

  # One call to name's rip4r-sim, from inside its namespace, a POST with
  # its header: [status, answer].
  def sim(name, method, path, body = {})
    script = <<~RUBY
      begin
        method, path, body = ARGV
        http = Net::HTTP.new('127.0.0.1', 8080)
        r = method == 'GET' ? http.get(path) : http.post(path, body, 'X-RIP4R' => 'routescope')
        puts JSON.generate([r.code.to_i, JSON.parse(r.body)])
      rescue SystemCallError => e
        puts JSON.generate([0, e.message])
      end
    RUBY
    out = IO.popen(['ip', 'netns', 'exec', ns(name), RbConfig.ruby, '-rjson', '-rnet/http', '-e', script,
                    method, path, JSON.generate(body)], err: File::NULL, &:read)
    JSON.parse(out)
  rescue JSON::ParserError
    [0, out]
  end

  def stop_rip4rd(name)
    pid = @pids.delete(name) or return
    Process.kill('TERM', pid)
    Process.wait(pid)
  rescue Errno::ESRCH, Errno::ECHILD
    nil
  end

  # One connection a call, closed: the API keeps at most 32.
  def call(name, method, params = {})
    client = RIP::Daemon::Client.new(socket(name))
    client.call(method, params)
  rescue RIP::Daemon::Client::Error
    nil
  ensure
    client&.close
  end

  # The kernel table, but the kernel's own routes: [prefix, protocol,
  # metric, gateway], sorted.
  def routes(name)
    JSON.parse(IO.popen(['ip', '-n', ns(name), '-j', 'route', 'show'], &:read))
        .reject { _1['protocol'] == 'kernel' }
        .map { [_1['dst'], _1['protocol'], _1['metric'] || 0, _1['gateway']] }.sort
  end

  def rip_routes(name) = routes(name).select { _1[1] == 'rip' }

  def socket(name) = File.join(@dir, "#{name}.sock")
  def log_path(name) = File.join(@dir, "#{name}.log")
  def log(name) = File.exist?(log_path(name)) ? File.read(log_path(name)) : ''
  def logs
    rip4rd = @pids.keys.union(@names - @frr).map { "#{_1}: #{log(_1)}" }
    frr = @frr.map { |n| "#{n} (FRR):\n#{vtysh(n, 'show ip rip')}\n#{File.read(File.join(@dir, "#{n}.ripd.log")).lines.last(40).join}" }
    (rip4rd + frr).join("\n")
  end

  def stop
    @pids.keys.each { stop_rip4rd(_1) }
    @frr.each { stop_frr(_1) }
    @names.each { system("ip netns del #{ns(_1)} 2> /dev/null") }
    FileUtils.rm_rf(@dir)
  end

  def sh(cmd)
    system(cmd, exception: true)
  end

  def stop_frr(name)
    run = "/var/run/frr/#{ns(name)}"
    pids = %w[ripd zebra mgmtd].filter_map do |d|
      pid = File.read("#{run}/#{d}.pid").to_i
      Process.kill('TERM', pid)
      pid
    rescue Errno::ENOENT, Errno::ESRCH
      nil
    end
    # Gone before their namespace is deleted, at most 3 s.
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 3
    pids.each do |pid|
      loop do
        Process.kill(0, pid)
        break if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

        sleep 0.05
      rescue Errno::ESRCH
        break
      end
    end
    FileUtils.rm_rf([run, "/etc/frr/#{ns(name)}"])
  end

  # In a test: waits for the block to be true, up to seconds; fails
  # naming what did not come, with every log.
  module Waiting
    def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    def eventually(seconds, what)
      deadline = now + seconds
      until (v = yield)
        flunk("#{what}, not within #{seconds} s\n#{@lab.logs}") if now > deadline
        sleep 0.1
      end
      v
    end
  end
end
