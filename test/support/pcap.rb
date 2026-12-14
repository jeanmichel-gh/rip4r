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

# The UDP datagrams of a capture: a pcap of Ethernet, then IPv4 or IPv6,
# then UDP, as tcpdump -w writes on Linux. Only what the fixtures need:
# no VLAN, no IPv6 extension header, no fragment.
module Pcap
  # ttl is IPv4's TTL or IPv6's hop limit.
  Datagram = Struct.new(:source, :sport, :destination, :dport, :ttl, :payload)

  module_function

  def datagrams(path)
    data = File.binread(path)
    off = 24
    out = []
    while off < data.bytesize
      incl = data.byteslice(off + 8, 4).unpack1('V')
      frame = data.byteslice(off + 16, incl)
      off += 16 + incl
      out << datagram(frame.byteslice(14..), frame.byteslice(12, 2).unpack1('n'))
    end
    out.compact
  end

  def datagram(ip, ethertype)
    case ethertype
    when 0x0800
      return nil unless ip.getbyte(9) == 17

      ihl = (ip.getbyte(0) & 0x0f) * 4
      udp(ip.byteslice(ihl, ip.byteslice(2, 2).unpack1('n') - ihl), address(ip.byteslice(12, 4)),
          address(ip.byteslice(16, 4)), ip.getbyte(8))
    when 0x86dd
      return nil unless ip.getbyte(6) == 17

      udp(ip.byteslice(40, ip.byteslice(4, 2).unpack1('n')), address(ip.byteslice(8, 16)),
          address(ip.byteslice(24, 16)), ip.getbyte(7))
    end
  end

  def udp(l4, src, dst, ttl)
    sport, dport, len = l4.unpack('nnn')
    Datagram.new(src, sport, dst, dport, ttl, l4.byteslice(8, len - 8))
  end

  def address(octets)
    require 'ipaddr'
    IPAddr.new_ntoh(octets).to_s
  end
end
