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

# The rip4r-sim program, run as it is run, without root: on lo, as
# 127.0.0.2/8, with a RIP port of its own, since 520 needs root, and
# driven over HTTP as routescope will drive it. Plain sockets stand for
# what it sends to. rip4r-sim against rip4rd over port 520 is
# test/interop/sim_test.rb.
#
# HTTP goes over a plain TCPSocket: net/http's module Net cannot load
# beside the functional tier's class Net (test/support/net.rb).
class SimProgram_Test < Test::Unit::TestCase
  ROOT = File.expand_path('../..', __dir__)
  SIM = '127.0.0.2'

  def setup
    @port = 20_000 + rand(20_000)
    @pids = []
    @socks = []
    @files = []
  end

  def teardown
    @socks.each(&:close)
    @pids.each do |pid|
      Process.kill('TERM', pid)
      Process.wait(pid)
    rescue Errno::ESRCH, Errno::ECHILD
      nil
    end
    @files.each { File.delete(_1) if File.exist?(_1) }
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

  def file(text)
    f = Tempfile.create(%w[rip4r-sim .yml])
    f.write(text)
    f.close
    @files << f.path << "#{f.path}.log"
    f.path
  end

  # Its API on a port of the kernel's choosing, read from its log: a port
  # picked here may be another program's, which would answer instead.
  def sim
    path = file("interface: lo\naddress: #{SIM}/8\napi: 127.0.0.1:0\n")
    @log = "#{path}.log"
    @pids << spawn(RbConfig.ruby, "#{ROOT}/exe/rip4r-sim", '-f', path, '-p', @port.to_s, '--log', @log,
                   out: File::NULL, err: File::NULL)
    @api = eventually { File.exist?(@log) && File.read(@log)[%r{API on http://127\.0\.0\.1:(\d+)}, 1] }.to_i
    get('/api')
  end

  # [status, answer] for one request; the sim closes each connection.
  def request(method, path, body = nil, header: true)
    s = TCPSocket.new('127.0.0.1', @api)
    head = "#{method} #{path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    head += "X-RIP4R: routescope\r\n" if header && method == 'POST'
    head += "Content-Length: #{body.bytesize}\r\n" if body
    s.write("#{head}\r\n#{body}")
    status = s.gets[/\AHTTP\/1.1 (\d+)/, 1].to_i
    nil until s.gets == "\r\n"
    [status, JSON.parse(s.read)]
  ensure
    s&.close
  end

  def get(path) = request('GET', path)[1]
  def post(path, body, header: true) = request('POST', path, JSON.generate(body), header: header)

  def socket(address, port)
    s = Socket.new(:INET, :DGRAM)
    s.bind(Addrinfo.udp(address, port))
    @socks << s
    s
  end

  def receive(sock, seconds = 5)
    eventually(seconds) { IO.select([sock], nil, nil, 0.05) }
    octets, from = sock.recvfrom(65_535)
    [RIP::Message.new(octets), from]
  end

  def test_faults_go_from_the_port_their_entry_says
    sim
    assert_equal 'X-RIP4R: routescope', get('/api')['post_header']
    receiver = socket('127.0.0.1', @port)
    code, a = post('/api/fault', { 'case' => 'not_from_rip_port', 'to' => '127.0.0.1' })
    assert_equal [200, 'discard', 1520], [code, a['action'], a['source_port']]
    m, from = receive(receiver)
    assert_equal [:response, SIM, 1520], [m.command, from.ip_address, from.ip_port]
    post('/api/fault', { 'case' => 'bad_metric', 'to' => '127.0.0.1' })
    m, from = receive(receiver)
    assert_equal [[17, 1], SIM, @port], [m.entries.map(&:metric), from.ip_address, from.ip_port]
    assert_equal({ 'not_from_rip_port' => 1, 'bad_metric' => 1 }, get('/api/sent')['fault'])
  end

  def test_a_post_without_the_header_sends_nothing
    sim
    receiver = socket('127.0.0.1', @port)
    code, a = post('/api/fault', { 'case' => 'bad_metric', 'to' => '127.0.0.1' }, header: false)
    assert_equal [403, 'a POST needs X-RIP4R: routescope'], [code, a['error']]
    assert_nil IO.select([receiver], nil, nil, 0.3)
    assert_equal({}, get('/api/sent')['fault'])
  end

  # 3.9.1: its neighbor answers a request for the whole table with its
  # routes and its own network, to the asker's port.
  def test_its_neighbor_answers_a_request
    sim
    code, a = post('/api/neighbor', { 'routes' => [{ 'prefix' => '10.5.0.0/16', 'metric' => 3 }] })
    assert_equal [200, 'lo'], [code, a['interface']]
    asker = socket('127.0.0.3', 0)
    asker.send(RIP::Message.new(command: :request, entries: [{ afi: 0, metric: 16 }]).encode, 0,
               Addrinfo.udp(SIM, @port))
    m, from = receive(asker)
    assert_equal [:response, @port], [m.command, from.ip_port]
    assert_equal [['127.0.0.0/8', 1], ['10.5.0.0/16', 3]].sort, m.entries.map { _1.to_hash.values_at(:prefix, :metric) }.sort
    eventually { get('/api/received')['messages'] == 1 }
    assert_equal 'request', get('/api/received')['last'][0]['command']
    assert_equal 409, post('/api/neighbor', {})[0]
    assert_equal 'neighbor', post('/api/stop', {})[1]['stopped']
  end

  def test_term_stops_it_with_status_0
    sim
    pid = @pids.pop
    Process.kill('TERM', pid)
    _, status = Process.wait2(pid)
    assert_equal 0, status.exitstatus
    assert_match(/rip4r-sim stopping/, File.read(@log))
  end

  def test_a_bad_file_is_refused_by_name
    _, err, status = Open3.capture3(RbConfig.ruby, "#{ROOT}/exe/rip4r-sim", '-f', file("interfaces: {}\n"))
    assert_equal [1, "rip4r-sim: interfaces: that is rip4rd's file; rip4r-sim's neighbor comes from POST /api/neighbor\n"],
                 [status.exitstatus, err]
    _, err, status = Open3.capture3(RbConfig.ruby, "#{ROOT}/exe/rip4r-sim")
    assert_equal 1, status.exitstatus
    assert_match(/Usage: rip4r-sim -f FILE/, err)
  end
end
