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

require 'ipaddr'
require 'socket'
require 'rip/message'

module RIP
  module Daemon
    # RIP over UDP: what Daemon::Core sends through, and where its
    # messages come from (RFC 2453 3.9, 4.5; rip.md, "The daemon").
    #
    # One socket per interface, on UDP port 520 of 0.0.0.0, bound to the
    # interface with SO_BINDTODEVICE and joined to 224.0.0.9 there, as
    # ldp4r's Hello sockets are. Measured on Linux 7.0, in two namespaces
    # joined by veths (2026-12-14):
    #
    # - A multicast to 224.0.0.9, a subnet broadcast and a unicast each
    #   reach the one socket bound to the interface they came in on, once.
    # - With IP_MULTICAST_LOOP off, our multicast does not come back to
    #   us; a broadcast does, so what comes from the interface's own
    #   address is dropped here.
    # - SO_BINDTODEVICE needs no privilege since Linux 5.7; port 520
    #   needs root, so a test gives a port of its own.
    #
    # A message is sent from the interface's socket, so from port 520, to
    # the Router's destination and port: 224.0.0.9, the subnet's
    # broadcast for RIP-1, or the address and port of a request (3.9.1).
    # Multicast goes with a TTL of 1 (4.5).
    #
    # on_packet is called from a reader thread with
    # (octets, interface:, source:, port:).
    class Udp
      PORT = Message::PORT
      GROUP = '224.0.0.9'
      # A UDP datagram's largest payload: RIP's 25 entries are 504
      # octets, but a longer message is read, so Validation can name it.
      MAX = 65_535

      attr_accessor :on_packet

      def initialize(port: PORT, logger: nil)
        @port = port
        @logger = logger
        @socks = {}
        @own = {}
        @threads = []
        @lock = Mutex.new
        @closed = false
      end

      # The interface's socket, opened once. Raises what the kernel says:
      # Errno::ENODEV when there is no such interface yet, Errno::EACCES
      # on port 520 without root, Errno::EADDRINUSE when another socket
      # holds the port on that interface.
      def open(interface, address:)
        @lock.synchronize do
          raise IOError, 'closed' if @closed
          return true if @socks.key?(interface)

          own = address.split('/').first
          index = ifindex(interface)
          sock = Socket.new(:INET, :DGRAM)
          begin
            sock.setsockopt(:SOCKET, :REUSEADDR, true)
            sock.setsockopt(:SOCKET, :BINDTODEVICE, interface)
            sock.setsockopt(:SOCKET, :BROADCAST, true)
            sock.bind(Addrinfo.udp('0.0.0.0', @port))
            sock.setsockopt(:IP, :ADD_MEMBERSHIP, mreqn(GROUP, own, index))
            sock.setsockopt(:IP, :MULTICAST_IF, mreqn('0.0.0.0', own, index))
            sock.setsockopt(:IP, :MULTICAST_TTL, [1].pack('i'))
            sock.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('i'))
          rescue SystemCallError
            sock.close
            raise
          end
          @socks[interface] = sock
          @own[interface] = own
          @threads << Thread.new(interface, sock) { |name, s| read(name, s) }
          true
        end
      end

      def open?(interface)
        @lock.synchronize { @socks.key?(interface) }
      end

      # The interface's socket closes, its link down or gone. Opened
      # again, it is bound anew: a link made again has another index.
      def release(interface)
        sock = @lock.synchronize do
          @own.delete(interface)
          @socks.delete(interface)
        end
        sock&.close
        nil
      end

      # The link's state from its flags: :running, :no_carrier (IFF_UP
      # without IFF_RUNNING: measured, the far end of a veth set down),
      # :admin_down, or :gone.
      def link(interface)
        flags = Socket.getifaddrs.find { _1.name == interface }&.flags
        return :gone unless flags
        return :admin_down unless flags.anybits?(Socket::IFF_UP)

        flags.anybits?(Socket::IFF_RUNNING) ? :running : :no_carrier
      end

      # Core's transport call.
      def deliver(octets, interface:, to:, port:)
        sock = @lock.synchronize { @socks[interface] }
        return log(:warn, "send on #{interface}: no socket") unless sock

        sock.send(octets, 0, Addrinfo.udp(to, port))
      rescue SystemCallError => e
        log(:warn, "send to #{to} on #{interface}: #{e.message}")
      end

      def close
        socks = @lock.synchronize do
          @closed = true
          @socks.values
        end
        socks.each { _1.close unless _1.closed? }
        @threads.each { _1.join(1) || _1.kill }
        self
      end

      private

      # struct ip_mreqn: the group, the local address, the interface index.
      def mreqn(group, address, index)
        IPAddr.new(group).hton + IPAddr.new(address).hton + [index].pack('i')
      end

      def ifindex(interface)
        Socket.getifaddrs.find { _1.name == interface }&.ifindex or raise Errno::ENODEV, interface
      end

      def read(interface, sock)
        own = @lock.synchronize { @own[interface] }
        loop do
          octets, from = sock.recvfrom(MAX)
          next if from.ip_address == own

          @on_packet&.call(octets, interface: interface, source: from.ip_address, port: from.ip_port)
        end
      rescue IOError, Errno::EBADF
        nil # closed
      rescue StandardError => e
        log(:error, "reader on #{interface}: #{e.class}: #{e.message}")
      end

      def log(level, message)
        @logger&.call(level, message)
        nil
      end
    end
  end
end
