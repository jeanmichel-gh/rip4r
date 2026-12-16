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

require 'fileutils'
require 'json'
require 'open3'
require 'rbconfig'
require 'tmpdir'

# FRR's ripd in one network namespace, our peer in another, joined by a
# veth pair: 10.0.12.1 ours, 10.0.12.2 FRR's. FRR also has 198.51.100.0/24
# on ext0, passive, so it has a network of its own to send. After isis's
# test/support/frr_lab.rb: FRR runs natively, under -N, as root.
#
# The interop tier omits a case without root or FRR, unless
# RIP4R_REQUIRE_FRR is set: then it fails. CI sets it.
class FrrRip
  FRR = '/usr/lib/frr'
  NAME = 'rip4r-wire'
  OURS = '10.0.12.1'
  THEIRS = '10.0.12.2'
  FRR_NETWORK = '198.51.100.0/24'
  # RFC 2453's timers, shortened so a regular update comes within the
  # test: update, timeout, garbage collection.
  TIMERS = '5 15 10'
  APPARMOR_PROFILES = '/sys/kernel/security/apparmor/profiles'
  # A line that starts a block of FRR's configuration, and so ends
  # `router rip`'s.
  BLOCK = /\A(router|interface|key chain|exit\b)/

  # The lines given under `router rip` that FRR's running configuration
  # does not have there. FRR 10.5.1, configured through vtysh right after
  # its daemons start, sometimes keeps `router rip` and drops the lines
  # after it from some point on: 2 rounds of 60 in its container, and
  # CI's run 49784036432, where `timers basic` was lost and ripd sent
  # every 30 s.
  def self.dropped(lines, running)
    wanted = lines.drop_while { _1 != 'router rip' }.drop(1).take_while { !BLOCK.match?(_1) }
    held = running.lines.map(&:strip).drop_while { _1 != 'router rip' }.drop(1).take_while { _1 != 'exit' }
    wanted - held
  end

  # Sends the lines, then sends them again while FRR's running
  # configuration lacks some under `router rip`, and says so on stderr.
  # FRR takes a line it already has without change.
  def self.configure_kept(lines, configure:, running:, within: 15, settle: 2)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + within
    configure.call(lines)
    loop do
      gone = nil
      settle_by = Process.clock_gettime(Process::CLOCK_MONOTONIC) + settle
      until (gone = dropped(lines, running.call)).empty? || Process.clock_gettime(Process::CLOCK_MONOTONIC) > settle_by
        sleep 0.2
      end
      return if gone.empty?
      raise "FRR's running configuration lacks #{gone.join(', ')} under router rip:\n#{running.call}" \
        if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      warn "FRR dropped #{gone.join(', ')} from router rip; its lines sent again"
      configure.call(lines)
    end
  end

  def self.available?
    return [false, 'needs root for network namespaces'] unless Process.uid.zero?
    unless %w[zebra mgmtd ripd].all? { File.executable?("#{FRR}/#{_1}") } && system('which vtysh > /dev/null')
      return [false, 'needs FRR (zebra, mgmtd, ripd, vtysh)']
    end
    return [false, 'needs iproute2'] unless system('which ip > /dev/null')
    if File.readable?(APPARMOR_PROFILES) && File.foreach(APPARMOR_PROFILES).any? { _1.start_with?('ripd (enforce)') }
      return [false, 'AppArmor confines ripd to FRR\'s default paths, and the test uses its own. ' \
                     'Unload the profile until reboot with: sudo apparmor_parser -R /etc/apparmor.d/ripd']
    end

    [true, nil]
  end

  # In a test's setup: omit without FRR, or fail when CI asks for it.
  def self.need(test)
    ok, why = available?
    return if ok

    ENV['RIP4R_REQUIRE_FRR'] ? test.flunk("RIP4R_REQUIRE_FRR is set: #{why}") : test.omit(why)
  end

  attr_reader :dir

  def initialize
    @frr_ns = "#{NAME}-frr"
    @our_ns = "#{NAME}-us"
    @run = "/var/run/frr/#{NAME}"
    @etc = "/etc/frr/#{NAME}"
    @dir = Dir.mktmpdir(NAME)
  end

  def start
    cleanup
    sh "ip netns add #{@frr_ns}"
    sh "ip netns add #{@our_ns}"
    sh "ip link add veth0 netns #{@our_ns} type veth peer name veth0 netns #{@frr_ns}"
    sh "ip -n #{@our_ns} addr add #{OURS}/24 dev veth0"
    sh "ip -n #{@frr_ns} addr add #{THEIRS}/24 dev veth0"
    sh "ip -n #{@frr_ns} link add ext0 type veth peer name ext1"
    sh "ip -n #{@frr_ns} addr add 198.51.100.1/24 dev ext0"
    [[@our_ns, %w[lo veth0]], [@frr_ns, %w[lo veth0 ext0 ext1]]].each do |ns, links|
      links.each { sh "ip -n #{ns} link set #{_1} up" }
    end
    start_frr
    start_peer
    # FRR lists veth0 before it answers on it. Its first packet there,
    # the request it sends when it starts (RFC 2453 3.9.1), says it does.
    raise "FRR sent nothing on veth0\n#{log}" unless wait_for { received.any? { _1[:from] == THEIRS } }

    self
  end

  def stop
    @peer&.puts(JSON.generate(op: 'quit'))
    @peer&.close
  rescue IOError, Errno::EPIPE
    nil
  ensure
    @peer = nil
    cleanup
  end

  # Send octets from our port 520, to the group by default.
  def send(octets, to: '224.0.0.9', port: 520)
    ask(op: 'send', hex: octets.unpack1('H*'), to: to, port: port)
  end

  # What reached us since the last call: [{ from:, port:, octets: }].
  def received
    ask(op: 'drain').fetch('packets').map do |p|
      { from: p['from'], port: p['port'], octets: [p['hex']].pack('H*') }
    end
  end

  def vtysh(cmd)
    out, = Open3.capture3('vtysh', '-N', NAME, '-c', cmd)
    out
  end

  # zebra's route for a prefix, as `show ip route PREFIX json` gives it,
  # or nil.
  def route(prefix)
    JSON.parse(vtysh("show ip route #{prefix} json")).fetch(prefix, []).find { _1['protocol'] == 'rip' }
  rescue JSON::ParserError
    nil
  end

  def wait_for(timeout = 15)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until (got = yield)
      return nil if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.2
    end
    got
  end

  def log
    File.exist?(File.join(@dir, 'ripd.log')) ? File.read(File.join(@dir, 'ripd.log')) : ''
  end

  private

  def start_frr
    FileUtils.mkdir_p([@run, @etc])
    File.write(File.join(@etc, 'zebra.conf'), "hostname #{NAME}\n")
    FileUtils.touch(File.join(@dir, 'ripd.log'))
    sh "chown -R frr:frr #{@run} #{@etc} #{@dir}"
    start_daemon('mgmtd', nil)
    start_daemon('zebra', File.join(@etc, 'zebra.conf'))
    start_daemon('ripd', nil)
    # Through vtysh, so the lines reach ripd whether mgmtd holds its
    # configuration or ripd does.
    lines = ["log file #{File.join(@dir, 'ripd.log')} debugging", 'debug rip events', 'debug rip packet',
             'router rip', 'network veth0', 'network ext0', 'passive-interface ext0', "timers basic #{TIMERS}"]
    FrrRip.configure_kept(lines, configure: ->(l) { config(*l) }, running: -> { vtysh('show running-config') })
    raise "ripd did not take its configuration:\n#{vtysh('show running-config')}" \
      unless wait_for(10) { vtysh('show ip rip status').include?('veth0') }
  end

  def config(*lines)
    args = ['vtysh', '-N', NAME, '-c', 'configure'] + lines.flat_map { ['-c', _1] }
    out, err, st = Open3.capture3(*args)
    raise "vtysh failed: #{out}#{err}" unless st.success?
  end

  def start_daemon(daemon, file)
    out = File.join(@dir, "#{daemon}.start.log")
    cmd = "ip netns exec #{@frr_ns} #{FRR}/#{daemon} -N #{NAME} -d #{"-f #{file} " if file}-i #{@run}/#{daemon}.pid"
    return if system("#{cmd} > #{out} 2>&1")

    raise "failed (#{$?.exitstatus}): #{cmd}\n#{File.read(out)}"
  end

  def start_peer
    peer = File.expand_path('rip_peer.rb', __dir__)
    @peer = IO.popen(['ip', 'netns', 'exec', @our_ns, RbConfig.ruby, peer, OURS], 'r+')
    raise 'our peer did not start' unless JSON.parse(@peer.gets.to_s)['ready']
  end

  def ask(cmd)
    @peer.puts(JSON.generate(cmd))
    JSON.parse(@peer.gets)
  end

  def cleanup
    %w[ripd zebra mgmtd].each do |d|
      pid_file = "#{@run}/#{d}.pid"
      next unless File.exist?(pid_file)

      begin
        Process.kill('TERM', File.read(pid_file).to_i)
      rescue Errno::ESRCH
        nil
      end
      File.delete(pid_file)
    end
    sleep 0.3
    [@frr_ns, @our_ns].each { system("ip netns del #{_1} 2>/dev/null") }
    FileUtils.rm_rf([@run, @etc])
  end

  def sh(cmd)
    system(cmd) or raise "failed: #{cmd}"
  end
end
