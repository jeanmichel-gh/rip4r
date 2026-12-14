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

require 'rip/kernel/netlink'

module RIP
  module Kernel
    # A kernel routing table in memory, with Netlink's methods and the
    # rules Netlink measured, for tests: an exclusive add refused at a
    # taken prefix and metric, a replace that overwrites whoever's route
    # is there, a delete that matches the protocol. Other protocols'
    # routes are put in with foreign.
    class Memory
      attr_reader :protocol, :requests, :links_told

      def initialize(protocol: 189)
        @protocol = protocol
        @table = {} # [prefix, metric] => Route, with its protocol
        @requests = []
        @refuse = {}
        @links_told = 0
      end

      def links_changed
        @links_told += 1
      end

      # Another protocol's route, as `ip route add ... proto PROTOCOL`.
      def foreign(prefix, gateway:, metric:, protocol: 4, interface: 'eth1')
        @table[[prefix, metric]] = Route.new(prefix: prefix, gateway: gateway, interface: interface, metric: metric,
                                             protocol: protocol)
      end

      # The administrator's `ip route del PREFIX metric METRIC`, with no
      # protocol: whoever's route is there goes.
      def remove(prefix, metric)
        @table.delete([prefix, metric])
      end

      # Every write for prefix raises error until cleared with nil.
      def refuse(prefix, error)
        error ? @refuse[prefix] = error : @refuse.delete(prefix)
      end

      def add(route)
        write(:add, route)
        raise Error, "another route to #{route.prefix} with metric #{route.metric} is in the kernel" if @table[route.key]

        @table[route.key] = ours(route)
      end

      def replace(route)
        write(:replace, route)
        @table[route.key] = ours(route)
      end

      def delete(route)
        write(:delete, route)
        @table.delete(route.key) if @table[route.key]&.protocol == @protocol
      end

      def dump(protocols: [@protocol])
        @table.values.select { protocols.include?(_1.protocol) }.map(&:dup)
      end

      # Every route, whoever's: what `ip route` would list.
      def all = @table.values.map(&:dup)

      def close; end

      private

      def write(op, route)
        @requests << [op, route.prefix]
        raise @refuse[route.prefix] if @refuse[route.prefix]
      end

      def ours(route)
        route.dup.tap { _1.protocol = @protocol }
      end
    end
  end
end
