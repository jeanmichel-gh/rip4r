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

require 'socket'
require 'ipaddr'
require 'rip/daemon/udp'

module RIP
  module Sim
    # How rip4r-sim reaches the wire.
    #
    # Its neighbor sends and receives as rip4rd does, through a
    # Daemon::Udp: one socket on the interface, port 520, joined to
    # 224.0.0.9 (open, release, deliver, on_packet).
    #
    # A crafted message (send and fault) goes out with craft, from any
    # source port and with any TTL, through a socket of its own on the
    # interface, opened for that message alone. With a source other than
    # the sim's own address it goes out through a raw socket, its IP and
    # UDP headers built here; that needs root (CAP_NET_RAW). Measured on
    # Linux 7.0 between two namespaces (2026-12-14):
    #
    # - a source off the link, 10.9.9.2, reaches the receiver's socket,
    #   multicast to 224.0.0.9 and unicast alike, when the receiver's
    #   reverse-path filter is off (rp_filter 0); on, strict or loose,
    #   its kernel drops it. Ubuntu turns the filter on.
    # - a source that is the receiver's own address does not: the
    #   receiver's kernel drops it before any socket sees it.
    class Wire
      attr_reader :udp

      def initialize(port: Daemon::Udp::PORT, logger: nil)
        @udp = Daemon::Udp.new(port: port, logger: logger)
      end

      def on_packet=(block)
        @udp.on_packet = block
      end

      def open(interface, address:) = @udp.open(interface, address: address)
      def release(interface) = @udp.release(interface)
      def deliver(...) = @udp.deliver(...)

      # octets to to:port on interface, from local or source, from
      # source_port, with ttl (1 to a group by default, the kernel's
      # otherwise). Raises what the kernel says.
      def craft(octets, interface:, local:, to:, port:, source_port:, source: nil, ttl: nil)
        if source && source != local
          raw(octets, interface: interface, source: source, to: to, port: port, source_port: source_port,
                      ttl: ttl || (IPAddr.new(to).to_i >> 28 == 0xe ? 1 : 64))
        else
          once(octets, interface: interface, local: local, to: to, port: port, source_port: source_port, ttl: ttl)
        end
      end

      def close
        @udp.close
      end

      # The IP and UDP headers for a payload, the UDP checksum over its
      # pseudo-header (RFC 768); the kernel fills in the IP checksum.
      def self.datagram(payload, source:, to:, port:, source_port:, ttl:)
        udp = [source_port, port, 8 + payload.bytesize, 0].pack('nnnn') + payload
        pseudo = IPAddr.new(source).hton + IPAddr.new(to).hton + [0, Socket::IPPROTO_UDP, udp.bytesize].pack('CCn')
        sum = checksum(pseudo + udp)
        udp[6, 2] = [sum.zero? ? 0xffff : sum].pack('n')
        [0x45, 0, 20 + udp.bytesize, 0, 0, ttl, Socket::IPPROTO_UDP, 0].pack('CCnnnCCn') +
          IPAddr.new(source).hton + IPAddr.new(to).hton + udp
      end

      def self.checksum(octets)
        octets += "\x00".b if octets.bytesize.odd?
        sum = octets.unpack('n*').sum
        sum = (sum & 0xffff) + (sum >> 16) while sum > 0xffff
        ~sum & 0xffff
      end

      private

      def once(octets, interface:, local:, to:, port:, source_port:, ttl:)
        sock = Socket.new(:INET, :DGRAM)
        sock.setsockopt(:SOCKET, :REUSEADDR, true)
        sock.setsockopt(:SOCKET, :BINDTODEVICE, interface)
        sock.setsockopt(:SOCKET, :BROADCAST, true)
        sock.bind(Addrinfo.udp(local, source_port))
        index = Socket.getifaddrs.find { _1.name == interface }&.ifindex or raise Errno::ENODEV, interface
        sock.setsockopt(:IP, :MULTICAST_IF, IPAddr.new('0.0.0.0').hton + IPAddr.new(local).hton + [index].pack('i'))
        sock.setsockopt(:IP, :MULTICAST_TTL, [ttl || 1].pack('i'))
        sock.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('i'))
        sock.setsockopt(:IP, :TTL, [ttl].pack('i')) if ttl
        sock.send(octets, 0, Addrinfo.udp(to, port))
      ensure
        sock&.close
      end

      def raw(octets, interface:, source:, to:, port:, source_port:, ttl:)
        sock = Socket.new(:INET, :RAW, Socket::IPPROTO_RAW)
        sock.setsockopt(:SOCKET, :BINDTODEVICE, interface)
        sock.setsockopt(:SOCKET, :BROADCAST, true)
        sock.send(self.class.datagram(octets, source: source, to: to, port: port, source_port: source_port, ttl: ttl),
                  0, Addrinfo.ip(to))
      ensure
        sock&.close
      end
    end
  end
end
