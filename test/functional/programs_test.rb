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
require 'socket'
require 'tempfile'
require 'rip4r'
require 'rip/daemon/client'

# The rip4rd program, run as it is run, without root: on lo, on a UDP
# port of its own, since 520 needs root. Two rip4rd talking over port
# 520 in network namespaces are test/interop/daemon_test.rb.
class Programs_Test < Test::Unit::TestCase
  ROOT = File.expand_path('../..', __dir__)

  def setup
    @tag = "rip4rd-prog-#{Process.pid}-#{rand(1 << 30)}"
    @port = 20_000 + rand(20_000)
    @pids = []
    @peer = nil
  end

  def teardown
    @peer&.close
    @pids.each do |pid|
      Process.kill('TERM', pid)
      Process.wait(pid)
    rescue Errno::ESRCH, Errno::ECHILD
      nil
    end
  end

  def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def eventually(seconds = 5)
    deadline = now + seconds
    until (v = yield)
      flunk 'timed out' if now > deadline
      Thread.pass
    end
    v
  end

  # rip4rd from a file, its log to a file; answers its client once the
  # API answers.
  def rip4rd(file, name: @tag)
    f = Tempfile.create(%w[rip4rd .yml])
    f.write(JSON.generate({ 'socket' => "@#{name}" }.merge(file)))
    f.close
    @log = "#{f.path}.log"
    @pids << spawn(RbConfig.ruby, "#{ROOT}/exe/rip4rd", '-f', f.path, '-p', @port.to_s, '--log', @log,
                   out: File::NULL, err: File::NULL)
    client = RIP::Daemon::Client.new("@#{name}")
    eventually { client.call('api.info') rescue nil }
    client
  end

  def lo_file(**more)
    { 'interfaces' => { 'lo' => { 'address' => '127.0.0.1/8' } },
      'redistribute' => [{ 'prefix' => '10.9.0.0/16', 'metric' => 2 }] }.merge(more.transform_keys(&:to_s))
  end

  # A plain UDP socket on 127.0.0.2, a port of the kernel's choosing.
  def peer
    @peer = Socket.new(:INET, :DGRAM)
    @peer.bind(Addrinfo.udp('127.0.0.2', 0))
    @peer
  end

  def receive(sock, seconds = 5)
    eventually(seconds) { IO.select([sock], nil, nil, 0.05) }
    octets, from = sock.recvfrom(65_535)
    [RIP::Message.new(octets), from]
  end

  # 3.9.1: a request for the whole table, from any port, is answered to
  # that port, from rip4rd's.
  def test_it_answers_a_request_with_its_table
    client = rip4rd(lo_file)
    sock = peer
    sock.send(RIP::Message.new(command: :request, entries: [{ afi: 0, metric: 16 }]).encode, 0,
              Addrinfo.udp('127.0.0.1', @port))
    m, from = receive(sock)
    assert_equal [:response, @port, '127.0.0.1'], [m.command, from.ip_port, from.ip_address]
    assert_include m.entries.map { _1.to_hash.values_at(:prefix, :metric) }, ['10.9.0.0/16', 2]
    assert_equal [%w[127.0.0.2 lo]], client.call('show.neighbors').map { _1.values_at('address', 'interface') }
    i = client.call('show.interfaces').first
    assert_equal %w[lo up], i.values_at('name', 'state')
    assert_equal 1, i['counters']['received']
    assert_operator i['counters']['sent'], :>=, 1
  end

  # A response from a port other than rip4rd's is no update (3.9.2), and
  # rip4rd says so on the neighbor.
  def test_a_response_from_another_port_is_a_finding
    client = rip4rd(lo_file)
    peer.send(RIP::Message.new(command: :response, entries: [{ prefix: '10.7.0.0/16', metric: 1 }]).encode, 0,
              Addrinfo.udp('127.0.0.1', @port))
    n = eventually { client.call('show.neighbors').first }
    assert_equal({ 'not_from_rip_port' => 1 }, n['bad_messages'])
    assert_nil client.call('show.routes', 'prefix' => '10.7.0.0/16').first
  end

  def test_an_interface_not_there_waits_and_rip4rd_runs
    client = rip4rd(lo_file(interfaces: { 'lo' => { 'address' => '127.0.0.1/8' },
                                          'rip4r-none0' => { 'address' => '10.0.99.1/24' } }))
    i = client.call('show.interfaces')
    assert_equal [%w[lo up], %w[rip4r-none0 waiting]], i.map { _1.values_at('name', 'state') }
    assert_match(/No such device/, i.last['error'])
    assert_match(/rip4r-none0 cannot be opened: No such device/, File.read(@log))
  end

  def test_a_second_rip4rd_on_the_socket_exits_at_once
    rip4rd(lo_file)
    out, err, status = Open3.capture3(RbConfig.ruby, "#{ROOT}/exe/rip4rd", '-s', "@#{@tag}", '-p', @port.to_s)
    assert_equal [0, ''], [status.exitstatus, out]
    assert_match(/another rip4rd answers on @#{@tag}; this one exits/, err)
  end

  def test_term_stops_it_with_status_0
    rip4rd(lo_file)
    pid = @pids.pop
    Process.kill('TERM', pid)
    _, status = Process.wait2(pid)
    assert_equal 0, status.exitstatus
    assert_match(/rip4rd stopping/, File.read(@log))
  end

  def test_a_bad_file_is_refused_by_name
    f = Tempfile.create(%w[rip4rd .yml])
    f.write("interfaces:\n  eth1:\n    address: 10.0.12.1/24\n    metric: 2\n")
    f.close
    _, err, status = Open3.capture3(RbConfig.ruby, "#{ROOT}/exe/rip4rd", '-f', f.path, '-s', "@#{@tag}")
    assert_equal [1, "rip4rd: unknown key of interface eth1 metric\n"], [status.exitstatus, err]
  end
end
