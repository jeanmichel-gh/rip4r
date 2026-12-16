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

require 'rip4r'
require 'rip/daemon/config'
require 'rip/daemon/core'
require 'rip/sim/injector'

# rip4r-sim's injector and one rip4rd Core on one manual clock, joined
# by a wire in memory: what the injector sends reaches the Core from the
# source and port it gives, and what the Core sends reaches the
# injector's neighbor, after a millisecond.
#
#   pair = SimPair.new(core: { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } } })
#   pair.sim.act('neighbor', 'routes' => ['10.5.0.0/16'])
#   pair.advance(6)
#   pair.core.routes
class SimPair
  CORE = '10.0.12.1'
  SIM = '10.0.12.2/24'

  # What the injector sends through.
  class Wire
    attr_reader :crafted, :delivered

    def initialize(pair)
      @pair = pair
      @crafted = []
      @delivered = []
    end

    def open(*) = true
    def release(*) = nil

    def deliver(octets, interface:, to:, port:)
      @delivered << [to, port]
      @pair.to_core(octets, source: SIM.split('/').first, port: RIP::Message::PORT, to: to)
    end

    def craft(octets, interface:, local:, to:, port:, source_port:, source: nil, ttl: nil)
      @crafted << { to: to, port: port, source: source, source_port: source_port, ttl: ttl, octets: octets }
      @pair.to_core(octets, source: source || local, port: source_port, to: to)
    end
  end

  # What the Core sends through.
  class CoreWire
    def initialize(pair) = @pair = pair

    def deliver(octets, interface:, to:, port:)
      @pair.to_sim(octets, to: to)
    end
  end

  include RIP

  attr_reader :scheduler, :core, :sim, :wire

  def initialize(core:, sim: SIM)
    @scheduler = Runtime::Scheduler.new(Runtime::ManualClock.new)
    @wire = Wire.new(self)
    @core = Daemon::Core.new(config: Daemon::Config.new(core), transport: CoreWire.new(self), scheduler: @scheduler,
                             random: Random.new(1))
    @sim = Sim::Injector.new(wire: @wire, scheduler: @scheduler, interface: 'eth1', address: sim, random: Random.new(2))
    @core.start
  end

  def to_core(octets, source:, port:, to:)
    return unless [Router::MULTICAST, Router::BROADCAST, '10.0.12.255', CORE].include?(to)

    @scheduler.after(0.001) { @core.receive(octets, interface: 'eth1', source: source, port: port) }
  end

  def to_sim(octets, to:)
    return unless [Router::MULTICAST, Router::BROADCAST, '10.0.12.255', SIM.split('/').first].include?(to)

    @scheduler.after(0.001) { @sim.receive(octets, interface: 'eth1', source: CORE, port: RIP::Message::PORT) }
  end

  def advance(seconds) = @scheduler.advance(seconds)

  def core_route(prefix) = @core.routes.find { _1[:prefix] == prefix }

  # The Core's events of a kind, as Hashes.
  def core_events(kind) = @core.events.since(0).map(&:to_h).select { _1[:kind] == kind.to_s }
end
