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
require 'rip/daemon/client'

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
#   lab.stop
class Rip4rdLab
  ROOT = File.expand_path('../..', __dir__)
  # Lab timers: update, timeout, garbage.
  TIMERS = { 'update' => 5, 'timeout' => 15, 'garbage' => 10 }.freeze

  # Omits the test without root, unless RIP4R_REQUIRE_FRR is set, as in
  # CI: then it fails.
  def self.need(test)
    why = ('needs root for network namespaces and port 520' unless Process.uid.zero?) ||
          ('needs iproute2' unless system('which ip > /dev/null'))
    return unless why

    ENV['RIP4R_REQUIRE_FRR'] ? test.flunk("RIP4R_REQUIRE_FRR is set: #{why}") : test.omit(why)
  end

  def initialize(prefix)
    @prefix = prefix
    @dir = Dir.mktmpdir(prefix)
    @pids = {}
    @names = []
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

  def rip4rd(name, file)
    path = File.join(@dir, "#{name}.yml")
    File.write(path, JSON.generate({ 'timers' => TIMERS }.merge(file).merge('socket' => socket(name))))
    @pids[name] = Process.spawn('ip', 'netns', 'exec', ns(name), RbConfig.ruby, "#{ROOT}/exe/rip4rd", '-f', path,
                                '--log', log_path(name), out: File::NULL, err: File::NULL)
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
  def logs = @pids.keys.union(@names).map { "#{_1}: #{log(_1)}" }.join("\n")

  def stop
    @pids.keys.each { stop_rip4rd(_1) }
    @names.each { system("ip netns del #{ns(_1)} 2> /dev/null") }
    FileUtils.rm_rf(@dir)
  end

  def sh(cmd)
    system(cmd, exception: true)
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
