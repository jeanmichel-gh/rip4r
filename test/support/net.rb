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
require_relative '../../rip4r'

# Routers on LANs, on one manual clock, for the Router's tests. What a
# router sends is encoded, decoded and given to the routers it reaches:
# every other router on the LAN for a multicast or a broadcast, the one
# with the address for a unicast. A delivery is a timer at once, so a
# router finishes what it is doing before another answers it.
class Net
  attr_reader :scheduler, :routers, :log

  # wall_start: the clock's time of day at 0, for keys' lifetimes.
  def initialize(seed: 1, wall_start: RIP::Runtime::ManualClock::WALL_START)
    @scheduler = RIP::Runtime::Scheduler.new(RIP::Runtime::ManualClock.new(wall_start: wall_start))
    @seed = seed
    @routers = {}
    @lans = Hash.new { |h, k| h[k] = [] }
    @log = []
    @down = {}
  end

  def now
    @scheduler.now
  end

  # A router named +name+, with interfaces { 'eth1' => [lan, address, options] }.
  def router(name, interfaces, **options)
    add(name, RIP::Router.new(scheduler: @scheduler, random: Random.new(@seed + @routers.size), **options), interfaces)
  end

  # A neighbor that misbehaves, RIP::Behaviour +script+, on the LANs.
  def behaviour(name, script, interfaces, **options)
    b = RIP::Behaviour.new(script, scheduler: @scheduler, random: Random.new(@seed + @routers.size), **options)
    add(name, b, interfaces)
  end

  def add(name, r, interfaces)
    @routers[name] = r
    interfaces.each do |ifname, (lan, address, opts)|
      r.add_interface(ifname, address: address, **(opts || {}))
      @lans[lan] << [name, ifname, address.split('/').first]
    end
    r.on_send { |s| deliver(name, s) }
    r
  end

  def [](name)
    @routers.fetch(name)
  end

  def start
    @routers.each_value(&:start)
    @scheduler.run_due
  end

  def advance(seconds)
    @scheduler.advance(seconds)
  end

  # A LAN that delivers nothing, both ways, until it is up again.
  def cut(lan)
    @down[lan] = true
  end

  def mend(lan)
    @down.delete(lan)
  end

  # The messages sent so far by +name+, as [time, Send].
  def sent(name, from: 0)
    @log.select { |t, n, _| n == name && t >= from }.map { |t, _, s| [t, s] }
  end

  private

  def deliver(name, send)
    @log << [now, name, send]
    lan, = @lans.find { |_, members| members.any? { |n, i, _| n == name && i == send.interface } }
    return if @down[lan]

    source = @lans[lan].find { |n, i, _| n == name && i == send.interface }[2]
    octets = send.message.encode
    @lans[lan].each do |n, i, address|
      next if n == name
      next unless [RIP::Router::MULTICAST, RIP::Router::BROADCAST].include?(send.to) ||
                  send.to == address || broadcast?(send.to, address, lan)

      @scheduler.after(0) do
        @routers[n].receive(RIP::Message.new(octets), interface: i, source: source, port: RIP::Message::PORT) unless @down[lan]
      end
    end
  end

  def broadcast?(to, _address, lan)
    @lans[lan].any? { |n, i, _| (iface = @routers[n].interfaces[i]) && iface.broadcast == to }
  end
end
