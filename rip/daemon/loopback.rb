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

require 'rip/router'

module RIP
  module Daemon
    # An in-memory network for daemons on one scheduler, for tests and the
    # functional tier, as bfd4r's Loopback, with LANs as
    # test/support/net.rb has them: each daemon's interface is attached to
    # a LAN with its address. A multicast or a broadcast reaches every
    # other interface on the LAN, a unicast the one with the address,
    # after a delay, from port 520. A LAN can be cut.
    #
    #   net = Loopback.new(scheduler)
    #   a = Core.new(config: c, transport: net.port(:a), scheduler: scheduler)
    #   net.attach(:a, a, interface: 'eth1', lan: :lan1, address: '10.0.12.1/24')
    class Loopback
      # One daemon's side: what Core calls deliver on.
      class Port
        def initialize(net, name)
          @net = net
          @name = name
        end

        def deliver(octets, interface:, to:, port:)
          @net.carry(@name, interface, octets, to: to, port: port)
        end
      end

      # Every message carried: [time, name, interface, to, octets].
      attr_reader :sent

      def initialize(scheduler, delay: 0.001)
        @scheduler = scheduler
        @delay = delay
        @members = Hash.new { |h, k| h[k] = [] }
        @cut = {}
        @sent = []
      end

      def port(name)
        Port.new(self, name)
      end

      # core receives on interface what reaches address on lan.
      def attach(name, core, interface:, lan:, address:)
        a, len = address.split('/')
        @members[lan] << { name: name, core: core, interface: interface, address: a,
                           broadcast: Router::Interface.new(interface, address: "#{a}/#{len || 32}").broadcast }
      end

      # Nothing crosses lan, either way, while it is cut.
      def cut(lan, on = true)
        @cut[lan] = on
      end

      def carry(name, interface, octets, to:, port:)
        @sent << [@scheduler.now, name, interface, to, octets]
        lan, members = @members.find { |_, m| m.any? { _1[:name] == name && _1[:interface] == interface } }
        return if lan.nil? || @cut[lan]

        from = members.find { _1[:name] == name && _1[:interface] == interface }
        members.each do |m|
          next if m.equal?(from)
          next unless [Router::MULTICAST, Router::BROADCAST, m[:broadcast], m[:address]].include?(to)

          @scheduler.after(@delay) do
            m[:core].receive(octets, interface: m[:interface], source: from[:address], port: Message::PORT) unless @cut[lan]
          end
        end
      end
    end
  end
end
