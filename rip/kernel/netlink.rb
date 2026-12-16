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
require 'io/wait'
require 'ipaddr'
require 'rip/runtime/clock'

module RIP
  # rip4rd's routes in the kernel (rip.md, "The daemon"; CLAUDE.md, "The
  # kernel").
  module Kernel
    # The kernel answered no, or did not answer.
    class Error < StandardError; end
    # The outcome of a request is not known: no reply came, or replies
    # were lost.
    class Uncertain < Error; end

    # One IPv4 route: prefix "10.9.0.0/16", its gateway, interface and
    # metric (the kernel's priority). protocol is read back from a dump.
    Route = Struct.new(:prefix, :gateway, :interface, :metric, :protocol, keyword_init: true) do
      # The kernel matches a route by table, prefix and metric.
      def key = [prefix, metric]
      def same?(other) = other && [prefix, gateway, interface, metric] == [other.prefix, other.gateway, other.interface, other.metric]
      def to_s = "#{prefix} via #{gateway} dev #{interface} metric #{metric}"
    end

    # The Linux routing table over rtnetlink, in plain Ruby: ospfv2's
    # Fib::Netlink, IPv4 with one next hop, its clock given.
    #
    #   nl = Kernel::Netlink.new(protocol: 189)
    #   nl.add(Kernel::Route.new(prefix: '10.9.0.0/16', gateway: '10.0.12.2', interface: 'eth1', metric: 120))
    #   nl.dump      # our routes: this protocol, this table
    #   nl.delete(route)
    #
    # Measured on Linux 7.0 with `ip route`, which sends the same
    # requests (2026-12-14):
    #
    # - An add with NLM_F_EXCL is refused ("File exists") when the table
    #   holds any route to the prefix at that metric, whoever's it is.
    # - A replace overwrites the route at that prefix and metric, whoever's
    #   it is. So only a route known to be ours is replaced.
    # - A delete naming protocol 189 is refused ("No such process") when
    #   the route there is another protocol's; one naming no protocol
    #   deletes it. So every delete names ours.
    # - Two routes to a prefix at different metrics are both kept, and
    #   the lower is used.
    #
    # Needs CAP_NET_ADMIN to write; reading needs none.
    class Netlink
      AF_NETLINK = 16
      NETLINK_ROUTE = 0

      RTM_NEWROUTE = 24
      RTM_DELROUTE = 25
      RTM_GETROUTE = 26
      NLMSG_ERROR = 2
      NLMSG_DONE = 3

      NLM_F_REQUEST = 0x1
      NLM_F_MULTI = 0x2
      NLM_F_ACK = 0x4
      NLM_F_DUMP_INTR = 0x10
      NLM_F_REPLACE = 0x100
      NLM_F_EXCL = 0x200
      NLM_F_CREATE = 0x400
      NLM_F_DUMP = 0x300

      RTA_DST = 1
      RTA_OIF = 4
      RTA_GATEWAY = 5
      RTA_PRIORITY = 6
      RTA_TABLE = 15

      RTN_UNICAST = 1
      RT_SCOPE_UNIVERSE = 0
      MAIN = 254

      RECV = 1 << 16
      LINKS_TTL = 30
      # A reply not here this many seconds after its request is not
      # coming: netlink(7), "Netlink is not a reliable protocol".
      TIMEOUT = 1.0
      ADDR = [AF_NETLINK, 0, 0, 0].pack('SSLL').freeze

      attr_reader :protocol, :table

      # protocol: our rtm_protocol, checked by Config
      # table:    the routing table, 254 is main
      # links:    ->() { { 'eth1' => ifindex } }, getifaddrs by default
      # socket:   a netlink socket to use, a fake in tests
      def initialize(protocol: 189, table: MAIN, links: nil, socket: nil, clock: Runtime::MonotonicClock.new,
                     timeout: TIMEOUT)
        @protocol = protocol
        @table = table
        @links_source = links || method(:host_links)
        @clock = clock
        @timeout = timeout
        @seq = 0
        @lock = Mutex.new
        @sock = socket || open_socket
      end

      # A route new to us. Refused (Kernel::Error) when the kernel has a
      # route to the prefix at this metric, whoever's it is.
      def add(route)
        request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, encode(route, hops: true))
      rescue Uncertain
        raise
      rescue Error => e
        raise unless e.message.start_with?('File exists')

        raise Error, "another route to #{route.prefix} with metric #{route.metric} is in the kernel"
      end

      # A route that is ours already. If it has gone, it is added again.
      def replace(route)
        request(RTM_NEWROUTE, NLM_F_REPLACE, encode(route, hops: true))
      rescue Uncertain
        raise
      rescue Error => e
        raise unless e.message.start_with?('No such file or directory')

        add(route)
      end

      # Ours only: the request names our protocol. Gone already is done.
      def delete(route)
        request(RTM_DELROUTE, 0, encode(route, hops: false))
      rescue Uncertain
        raise
      rescue Error => e
        raise unless e.message.start_with?('No such process')
      end

      # Our routes in our table. protocols reads others' instead, to look.
      def dump(protocols: [@protocol])
        names = links(fresh: true).invert
        msgs = @lock.synchronize { collect(send_msg(RTM_GETROUTE, NLM_F_DUMP, rtmsg(0, 0, 0))) }
        msgs.filter_map { |type, body| decode(body, names, protocols) if type == RTM_NEWROUTE }
      end

      def close
        @sock.close unless @sock.closed?
      end

      # Links changed: the interface map is read again before the next
      # route.
      def links_changed
        @links = nil
      end

      # The request a route makes, for a test: [type, flags, body].
      def message(op, route)
        case op
        when :add then [RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, encode(route, hops: true)]
        when :replace then [RTM_NEWROUTE, NLM_F_REPLACE, encode(route, hops: true)]
        when :delete then [RTM_DELROUTE, 0, encode(route, hops: false)]
        end
      end

      private

      def open_socket
        sock = Socket.new(AF_NETLINK, Socket::SOCK_RAW, NETLINK_ROUTE)
        sock.bind(ADDR)
        sock
      rescue StandardError
        sock&.close
        raise
      end

      # rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type,
      # flags (linux/rtnetlink.h).
      def rtmsg(dst_len, table, protocol)
        [Socket::AF_INET, dst_len, 0, 0, table < 256 ? table : 252, protocol, RT_SCOPE_UNIVERSE, RTN_UNICAST, 0]
          .pack('CCCCCCCCL')
      end

      def attr(type, data)
        len = 4 + data.bytesize
        [len, type].pack('SS') + data + ("\0" * pad(len))
      end

      def pad(len) = (4 - (len % 4)) % 4

      def encode(route, hops:)
        address, len = route.prefix.split('/')
        body = rtmsg(Integer(len), @table, @protocol)
        body << attr(RTA_TABLE, [@table].pack('L'))
        body << attr(RTA_DST, IPAddr.new(address).hton)
        body << attr(RTA_PRIORITY, [route.metric].pack('L'))
        return body unless hops

        body << attr(RTA_GATEWAY, IPAddr.new(route.gateway).hton)
        body << attr(RTA_OIF, [ifindex(route.interface)].pack('l'))
      end

      def ifindex(name)
        links[name] || links(fresh: true)[name] or raise Error, "no interface #{name}"
      end

      def request(type, flags, body)
        @lock.synchronize { collect(send_msg(type, flags | NLM_F_ACK, body)) }
        nil
      end

      def send_msg(type, flags, body)
        @seq = (@seq + 1) & 0xffff_ffff
        @sock.send([16 + body.bytesize, type, flags | NLM_F_REQUEST, @seq, 0].pack('LSSLL') + body, 0, ADDR)
        @seq
      rescue SystemCallError => e
        raise Error, e.message
      end

      # Replies to seq until the ack, an error or the end of a dump. A
      # dump flagged NLM_F_DUMP_INTR changed while it was read.
      def collect(seq)
        out = []
        intr = false
        deadline = @clock.now + @timeout
        loop do
          each_reply(receive(deadline)) do |type, flags, mseq, body|
            next unless mseq == seq

            intr ||= flags.anybits?(NLM_F_DUMP_INTR)
            case type
            when NLMSG_ERROR
              err = body.unpack1('l')
              raise Error, errno_message(err) unless err.zero?

              return out
            when NLMSG_DONE
              err = body.bytesize >= 4 ? body.unpack1('l') : 0
              raise Error, errno_message(err) unless err.zero?
              raise Uncertain, 'dump interrupted: the table changed while it was read' if intr

              return out
            else
              out << [type, body]
              return out unless flags.anybits?(NLM_F_MULTI)
            end
          end
        end
      end

      def receive(deadline)
        loop do
          left = deadline - @clock.now
          raise Uncertain, "no reply from the kernel within #{@timeout} s" if left <= 0

          data = @sock.recv_nonblock(RECV, exception: false)
          return data unless data == :wait_readable
          raise Uncertain, "no reply from the kernel within #{@timeout} s" unless @sock.wait_readable(left)
        end
      rescue Errno::ENOBUFS
        raise Uncertain, 'replies lost: the receive buffer overflowed'
      rescue SystemCallError => e
        raise Error, e.message
      end

      def each_reply(data)
        off = 0
        while off + 16 <= data.bytesize
          len, type, flags, mseq, = data.byteslice(off, 16).unpack('LSSLL')
          break if len < 16

          yield type, flags, mseq, data.byteslice(off + 16, len - 16)
          off += len + pad(len)
        end
      end

      def errno_message(err) = SystemCallError.new(nil, -err).message.sub(/ - .*\z/, '')

      def decode(body, names, protocols)
        family, dst_len, _, _, table, protocol, _, type, = body.unpack('CCCCCCCCL')
        return nil unless family == Socket::AF_INET && protocols.include?(protocol) && type == RTN_UNICAST

        attrs = attrs(body.byteslice(12..))
        table = attrs[RTA_TABLE].unpack1('L') if attrs[RTA_TABLE]
        return nil unless table == @table

        dst = attrs[RTA_DST] ? IPAddr.new_ntoh(attrs[RTA_DST]).to_s : '0.0.0.0'
        oif = attrs[RTA_OIF]&.unpack1('l')
        Route.new(prefix: "#{dst}/#{dst_len}", gateway: attrs[RTA_GATEWAY] && IPAddr.new_ntoh(attrs[RTA_GATEWAY]).to_s,
                  interface: oif && names.fetch(oif, "if#{oif}"),
                  metric: attrs[RTA_PRIORITY] ? attrs[RTA_PRIORITY].unpack1('L') : 0, protocol: protocol)
      end

      def attrs(data)
        out = {}
        off = 0
        while off + 4 <= data.bytesize
          len, type = data.byteslice(off, 4).unpack('SS')
          break if len < 4

          out[type & 0x3fff] = data.byteslice(off + 4, len - 4)
          off += len + pad(len)
        end
        out
      end

      # Interface name => index, read again when a name is missing or the
      # map is LINKS_TTL old: one getifaddrs per route would be two
      # netlink dumps per route.
      def links(fresh: false)
        if fresh || @links.nil? || @clock.now - @links_at > LINKS_TTL
          @links = @links_source.call
          @links_at = @clock.now
        end
        @links
      end

      # Device names only: an address label such as eth1:vip is not one.
      def host_links
        Socket.getifaddrs.each_with_object({}) { |ifa, h| h[ifa.name] = ifa.ifindex unless ifa.name.include?(':') }
      end
    end
  end
end
