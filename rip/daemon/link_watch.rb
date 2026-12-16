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

module RIP
  module Daemon
    # The kernel's word that a link changed, from a netlink socket in the
    # RTNLGRP_LINK group, read on a thread of its own: ospfv2's LinkWatch.
    # Each read that holds an RTM_NEWLINK or RTM_DELLINK calls the block
    # once, and so does the start, once subscribed; what changed is read
    # again from the interfaces' flags, so the message is not decoded.
    #
    #   watch = LinkWatch.new { runner.push_links }.start
    #   watch.stop
    #
    # A lost carrier then takes its interface down at once, not when its
    # routes time out 180 s later. Reading needs no privilege.
    class LinkWatch
      AF_NETLINK = 16
      NETLINK_ROUTE = 0
      RTMGRP_LINK = 1 # 1 << (RTNLGRP_LINK - 1), RTNLGRP_LINK = 1
      RTM_NEWLINK = 16
      RTM_DELLINK = 17
      RECV = 65_536
      WAIT = 0.25 # seconds between looks at the stop flag

      def initialize(&on_change)
        @on_change = on_change
        @stop = false
        @thread = nil
      end

      # Subscribes, then calls the block once: a link that changed before
      # the subscribe, after its interface was opened, sends no message
      # that this socket reads.
      def start
        @sock = Socket.new(AF_NETLINK, Socket::SOCK_RAW, NETLINK_ROUTE)
        @sock.bind([AF_NETLINK, 0, 0, RTMGRP_LINK].pack('SSLL'))
        @on_change.call
        @thread = Thread.new { run }
        self
      end

      def running? = @thread&.alive? || false

      def stop
        @stop = true
        @thread&.join(2)
        @thread = nil
        @sock&.close
        @sock = nil
        self
      end

      # Whether data, one read from the socket, says a link changed.
      def self.link_changed?(data)
        off = 0
        while off + 16 <= data.bytesize
          len, type = data.byteslice(off, 6).unpack('LS')
          return false if len < 16
          return true if [RTM_NEWLINK, RTM_DELLINK].include?(type)

          off += (len + 3) & ~3
        end
        false
      end

      private

      def run
        until @stop
          next unless @sock.wait_readable(WAIT)

          begin
            data = @sock.recv(RECV)
          rescue Errno::ENOBUFS
            # The kernel dropped messages: what changed is unknown, so look.
            @on_change.call
            next
          end
          @on_change.call if self.class.link_changed?(data)
        end
      rescue IOError, SystemCallError
        nil # closed by stop
      end
    end
  end
end
