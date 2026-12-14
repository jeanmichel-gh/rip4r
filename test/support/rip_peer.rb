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

# Our end of the wire, for test/support/frr_rip.rb. It runs in our
# network namespace, holds UDP port 520 and the RIP-2 group 224.0.0.9 on
# the address it is given, and takes one JSON command a line:
#
#   {"op":"send","hex":"0201...","to":"224.0.0.9","port":520}
#   {"op":"drain"}   answers {"packets":[{"from":..,"port":..,"hex":..}]}
#   {"op":"quit"}
#
# It sends and keeps octets only; the test reads them with the codec.

require 'ipaddr'
require 'json'
require 'socket'

local = ARGV.fetch(0)
group = '224.0.0.9'
sock = UDPSocket.new
sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_REUSEADDR, 1)
sock.bind('0.0.0.0', 520)
sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_ADD_MEMBERSHIP, IPAddr.new(group).hton + IPAddr.new(local).hton)
sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MULTICAST_IF, IPAddr.new(local).hton)
sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MULTICAST_TTL, [1].pack('i'))
sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MULTICAST_LOOP, [0].pack('i'))

packets = Queue.new
Thread.new do
  loop do
    data, from = sock.recvfrom(65_535)
    packets << { from: from[3], port: from[1], hex: data.unpack1('H*') }
  end
end

$stdout.sync = true
puts JSON.generate(ready: true)
$stdin.each_line do |line|
  cmd = JSON.parse(line)
  case cmd['op']
  when 'send'
    sock.send([cmd['hex']].pack('H*'), 0, cmd.fetch('to'), cmd.fetch('port', 520))
    puts JSON.generate(sent: true)
  when 'drain'
    got = []
    got << packets.pop until packets.empty?
    puts JSON.generate(packets: got)
  when 'quit'
    break
  end
end
