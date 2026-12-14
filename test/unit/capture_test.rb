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
require 'stringio'
require 'tmpdir'
require 'rbconfig'
require 'rip4r'
require 'rip/capture'

# rip4r capture on a saved pcap: the capture line first, then a packet a
# line, in routescope's envelope; an error is a line too, and exit 1.
class Capture_Test < Test::Unit::TestCase
  FIXTURE = File.expand_path('../fixtures/frr-md5.pcap', __dir__)
  ROOT = File.expand_path('../..', __dir__)

  def run_capture(*argv)
    out = StringIO.new
    status = RIP::Capture.run(argv, out: out)
    [status, out.string.lines.map { JSON.parse(_1) }]
  end

  def test_a_file_capture_line_then_packets
    status, lines = run_capture('capture', '-r', FIXTURE)
    assert_equal 0, status
    assert_equal({ 'interface' => nil, 'file' => FIXTURE, 'link' => 'ethernet', 'filter' => RIP::Capture::FILTER,
                   'unit' => 'frame' }, lines.first['capture'])
    packets = lines.drop(1).map { _1['packet'] }
    assert_equal (1..packets.size).to_a, packets.map { _1['seq'] }
    p = packets.find { _1['summary'].include?('Response') }
    assert_equal %w[seq time length hex summary fields errors], p.keys
    assert_match(/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z\z/, p['time'])
    assert_equal p['length'] * 2, p['hex'].size
    assert_equal %w[Ethernet IPv4 UDP RIP], p['fields'].map { _1['name'] }
  end

  def test_count_stops_it
    _, lines = run_capture('-r', FIXTURE, '-c', '2')
    assert_equal 3, lines.size
  end

  def test_errors_are_lines
    status, lines = run_capture('-r', '/nonexistent.pcap')
    assert_equal 1, status
    assert_match(/No such file/, lines.first['error'])
    Dir.mktmpdir do |d|
      File.binwrite(File.join(d, 'x'), 'not a pcap at all, longer than a header')
      assert_match(/not a pcap stream/, run_capture('-r', File.join(d, 'x')).last.first['error'])
      File.binwrite(File.join(d, 'y'), [0xa1b2c3d4, 2, 4, 0, 0, 65_535, 105].pack('VvvVVVV'))
      assert_equal 'link type 105 is not supported', run_capture('-r', File.join(d, 'y')).last.first['error']
    end
    assert_match(/invalid option/, run_capture('--bogus').last.first['error'])
  end

  def test_the_filter_on_any_lets_what_is_not_ip_through
    assert_equal 'udp port 520 or udp port 521 or not (ip or ip6)', RIP::Capture::FILTER_ANY
    assert_equal %w[tcpdump -U -n -s 0 -y LINUX_SLL -w - -i any],
                 RIP::Capture.tcpdump(interface: 'any', filter: RIP::Capture::FILTER_ANY).first(11)
  end

  # The program, as routescope runs it: rip4r capture, from stdin.
  def test_the_program_reads_stdin
    out = IO.popen([RbConfig.ruby, "#{ROOT}/exe/rip4r", 'capture', '-r', '-'], 'r+') do |io|
      io.write(File.binread(FIXTURE))
      io.close_write
      io.read
    end
    assert_equal 0, $?.exitstatus
    lines = out.lines.map { JSON.parse(_1) }
    assert_equal '-', lines.first['capture']['file']
    assert_equal 'RIPv2, Request, length: 24', lines[1]['packet']['summary']
    assert_match(/Usage: rip4r COMMAND/, IO.popen([RbConfig.ruby, "#{ROOT}/exe/rip4r", '-h'], &:read))
  end
end
