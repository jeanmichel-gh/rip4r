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

require 'test/unit'
require 'rip4r'
require 'rip/daemon/core'
require 'rip/kernel/memory'

# The Core on a manual clock, its transport a list: what it sends, what
# it keeps of each neighbor, its tables and its events.
class Core_Test < Test::Unit::TestCase
  include RIP

  class Wire
    attr_reader :sent

    def initialize = @sent = []
    def deliver(octets, interface:, to:, port:) = @sent << [interface, to, port, RIP::Message.new(octets)]
  end

  PEER = '10.0.12.2'

  def setup
    @s = Runtime::Scheduler.new(Runtime::ManualClock.new)
    @wire = Wire.new
    config = Daemon::Config.new(
      'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' }, 'eth2' => { 'address' => '10.0.13.1/24', 'password' => 'secret' } },
      'redistribute' => [{ 'prefix' => '10.8.0.0/16', 'metric' => 2, 'tag' => 7 }]
    )
    @core = Daemon::Core.new(config: config, transport: @wire, scheduler: @s, random: Random.new(1))
    @core.start
  end

  def hear(entries = [{ prefix: '10.9.0.0/16', metric: 1 }], from: PEER, iface: 'eth1', **fields)
    @core.receive(Message.new(command: :response, entries: entries, **fields).encode, interface: iface, source: from)
    @s.run_due
  end

  def kinds = @core.events.since(0).map { [_1.kind, _1.peer] }

  def test_it_sends_the_routers_messages_through_the_transport
    requests = @wire.sent.select { _1[3].request? }
    assert_equal [%w[eth1 224.0.0.9], %w[eth2 224.0.0.9]], requests.map { _1[0, 2] }
    assert_equal [520], @wire.sent.map { _1[2] }.uniq
    assert_equal 'secret', requests[1][3].auth.password
  end

  def test_the_file_makes_the_router
    assert_equal [['10.0.12.0/24', :connected], ['10.0.13.0/24', :connected], ['10.8.0.0/16', :static]],
                 @core.routes.map { _1.values_at(:prefix, :kind) }
    assert_equal 7, @core.routes.last[:tag]
  end

  def test_show_routes_gives_the_timer_as_seconds_left
    hear
    @s.advance(30)
    r = @core.routes.find { _1[:prefix] == '10.9.0.0/16' }
    assert_equal({ prefix: '10.9.0.0/16', metric: 2, kind: :rip, next_hop: PEER, interface: 'eth1', from: PEER,
                   changed: false, timer: :timeout, expires_in: 150.0 }, r)
    @s.advance(160)
    r = @core.routes.find { _1[:prefix] == '10.9.0.0/16' }
    assert_equal [16, :garbage, 110.0], r.values_at(:metric, :timer, :expires_in)
  end

  def test_show_neighbors_counts_messages_and_findings
    hear
    @s.advance(4)
    hear([{ prefix: '127.0.0.0/8', metric: 1 }, { prefix: '10.9.0.0/16', metric: 1 }])
    hear([{ address: '10.9.0.0', metric: 1 }], version: 0)
    @core.receive("\x02\x02".b, interface: 'eth1', source: PEER)
    assert_equal [{ address: PEER, interface: 'eth1', version: 0, messages: 4, last_heard: 0.0,
                    bad_messages: { version_zero: 1, too_short: 1 }, bad_entries: { bad_destination: 1 } }],
                 @core.neighbors
  end

  def test_each_neighbor_is_kept_by_interface_and_address
    hear
    hear(from: '10.0.12.3')
    hear(from: '10.0.13.2', iface: 'eth2', auth: { type: :password, password: 'secret' })
    assert_equal [%w[eth1 10.0.12.2], %w[eth1 10.0.12.3], %w[eth2 10.0.13.2]],
                 @core.neighbors.map { _1.values_at(:interface, :address) }
  end

  def test_an_unknown_interface_is_refused
    assert_raise(ArgumentError) { @core.receive(Message.new(command: :response).encode, interface: 'eth9', source: PEER) }
  end

  def test_show_interfaces_with_their_counts
    hear
    i = @core.interfaces
    assert_equal [{ name: 'eth1', address: '10.0.12.1/24', cost: 1, send: :rip2, receive: :both,
                    split_horizon: :poisoned_reverse, state: :up }, { auth: :password }],
                 [i[0].except(:counters), i[1].slice(:auth)]
    assert_equal 1, i[0][:counters][:received]
    assert_operator i[0][:counters][:sent], :>=, 1
  end

  def test_events_for_routes_findings_and_neighbors
    hear
    hear([{ prefix: '10.7.0.0/16', metric: 17 }])
    ev = @core.events.since(0)
    route = ev.find { _1.kind == :route && _1.data[:prefix] == '10.9.0.0/16' }
    assert_equal ['10.9.0.0/16 add, metric 2 via 10.0.12.2', PEER, :add], [route.message, route.peer, route.data[:event]]
    finding = ev.find { _1.kind == :finding }
    assert_equal [:warn, PEER, { finding: :bad_metric, action: :ignore_entry, entry: 0, interface: 'eth1' }],
                 [finding.level, finding.peer, finding.data]
    assert_equal 1, ev.count { _1.kind == :neighbor }
    assert_include kinds, [:config, nil]
  end

  def test_clear_routes_drops_learned_routes_and_asks_again
    hear
    sent = @wire.sent.size
    assert_equal({ dropped: 1 }, @core.clear_routes)
    @s.run_due
    assert_equal 16, @core.routes.find { _1[:prefix] == '10.9.0.0/16' }[:metric]
    assert_equal 2, @wire.sent[sent..].count { _1[3].request? }
    assert_match(/clear.routes: 1 learned route/, @core.events.since(0).last(3).map(&:message).join("\n"))
  end

  def test_show_configuration_is_masked
    assert_equal 'redacted', @core.configuration[:interfaces]['eth2'][:password]
  end

  # A transport that opens an interface only from a given time, as one
  # whose link containerlab adds after the container starts.
  class LateWire < Wire
    def initialize(scheduler, ready_at)
      super()
      @s = scheduler
      @ready_at = ready_at
    end

    def open(name, address:)
      _ = address
      raise Errno::ENODEV, name if @ready_at[name] && @s.now < @ready_at[name]

      true
    end
  end

  def test_an_interface_not_there_is_tried_again_every_second
    s = Runtime::Scheduler.new(Runtime::ManualClock.new)
    wire = LateWire.new(s, 'eth2' => 2.5)
    config = Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' },
                                                  'eth2' => { 'address' => '10.0.13.1/24' } })
    core = Daemon::Core.new(config: config, transport: wire, scheduler: s, random: Random.new(1))
    core.start
    s.run_due
    assert_equal [%w[eth1 up], %w[eth2 waiting]], core.interfaces.map { [_1[:name], _1[:state].to_s] }
    assert_equal 'No such device - eth2', core.interfaces.last[:error]
    assert_equal ['eth1'], wire.sent.select { _1[3].request? }.map(&:first)
    s.run_until(2)
    assert_nil core.routes.find { _1[:prefix] == '10.0.13.0/24' }
    s.run_until(3)
    assert_equal [%w[eth1 up], %w[eth2 up]], core.interfaces.map { [_1[:name], _1[:state].to_s] }
    assert_equal %w[eth1 eth2], wire.sent.select { _1[3].request? }.map(&:first)
    assert_equal 1, core.routes.find { _1[:prefix] == '10.0.13.0/24' }[:metric]
    messages = core.events.since(0).select { _1.kind == :config }.map(&:message)
    assert_equal 1, messages.grep(/eth2 cannot be opened: No such device - eth2; tried again every 1.0 s/).size
    assert_include messages, 'eth2 opened'
    s.run_until(10)
    assert_equal 2, wire.sent.count { _1[3].request? }, 'no more tries once open'
  end

  # With a kernel: learned routes go in at 120 and their state is on
  # show.routes; what the kernel refuses is a kernel event; stop takes
  # ours out.
  def test_learned_routes_go_in_the_kernel
    s = Runtime::Scheduler.new(Runtime::ManualClock.new)
    k = Kernel::Memory.new
    k.foreign('10.8.0.0/16', gateway: '10.0.12.9', metric: 120)
    config = Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } })
    core = Daemon::Core.new(config: config, transport: Wire.new, scheduler: s, random: Random.new(1), kernel: k)
    core.start
    core.receive(Message.new(command: :response, entries: [{ prefix: '10.9.0.0/16', metric: 1 },
                                                           { prefix: '10.8.0.0/16', metric: 1 }]).encode,
                 interface: 'eth1', source: PEER)
    rows = core.routes.to_h { [_1[:prefix], _1[:kernel]] }
    assert_equal({ '10.0.12.0/24' => nil, '10.9.0.0/16' => :installed,
                   '10.8.0.0/16' => 'another route to 10.8.0.0/16 with metric 120 is in the kernel' }, rows)
    assert_equal [['10.8.0.0/16', 4], ['10.9.0.0/16', 189]], k.all.map { [_1.prefix, _1.protocol] }.sort
    ev = core.events.since(0).find { _1.kind == :kernel }
    assert_equal [:warn, '10.8.0.0/16'], [ev.level, ev.data[:prefix]]
    assert_equal [true, 120, 189, 1], core.kernel.values_at(:install, :metric, :protocol, :installed)
    core.stop
    assert_equal [['10.8.0.0/16', 4]], k.all.map { [_1.prefix, _1.protocol] }
  end

  # A transport whose links the test sets, as Udp reads them from the
  # interfaces' flags.
  class LinkWire < Wire
    attr_reader :links, :released

    def initialize
      super
      @links = Hash.new(:running)
      @released = []
    end

    def link(name) = @links[name]
    def open(_name, address:) = address && true
    def release(name) = @released << name
  end

  def linked(kernel: nil)
    @s = Runtime::Scheduler.new(Runtime::ManualClock.new)
    @lw = LinkWire.new
    yield @lw if block_given?
    config = Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' },
                                                  'eth2' => { 'address' => '10.0.13.1/24' } })
    @core = Daemon::Core.new(config: config, transport: @lw, scheduler: @s, random: Random.new(1), kernel: kernel)
    @core.start
    @s.run_due
  end

  def states = @core.interfaces.to_h { [_1[:name], [_1[:state], _1[:error]]] }

  def test_an_interface_without_carrier_waits_for_it
    linked { _1.links['eth2'] = :no_carrier }
    assert_equal({ 'eth1' => [:up, nil], 'eth2' => [:waiting, 'no carrier'] }, states)
    assert_equal %w[eth1], @lw.sent.select { _1[3].request? }.map(&:first)
    @lw.links['eth2'] = :running
    @core.links_changed
    assert_equal({ 'eth1' => [:up, nil], 'eth2' => [:up, nil] }, states)
    assert_equal %w[eth1 eth2], @lw.sent.select { _1[3].request? }.map(&:first)
  end

  # Carrier lost: at once, not when the routes time out, the interface
  # goes down, its routes leave the table's service and the kernel, and
  # the other interface is told; carrier back, it comes up and asks.
  def test_carrier_lost_takes_the_interface_down_at_once
    k = Kernel::Memory.new
    linked(kernel: k)
    hear([{ prefix: '10.9.0.0/16', metric: 1 }])
    assert_equal ['10.9.0.0/16'], k.all.map(&:prefix)
    sent = @lw.sent.size
    @lw.links['eth1'] = :no_carrier
    @core.links_changed
    @s.run_due
    assert_equal({ 'eth1' => [:waiting, 'no carrier'], 'eth2' => [:up, nil] }, states)
    assert_equal [], k.all, 'out of the kernel at once'
    assert_equal 1, k.links_told, 'the kernel writer reads the interfaces again'
    assert_equal ['eth1'], @lw.released
    @s.advance(5) # the triggered update's hold, from the update that told of 10.9.0.0/16 (3.10.1)
    poison = @lw.sent[sent..].select { _1[0] == 'eth2' && _1[3].response? }.flat_map { _1[3].entries.map(&:to_hash) }
    assert_include poison, { prefix: '10.9.0.0/16', metric: 16 }
    assert_include poison, { prefix: '10.0.12.0/24', metric: 16 }
    assert_include @core.events.since(0).map(&:message), 'eth1 down: no carrier'
    @lw.links['eth1'] = :running
    @core.links_changed
    assert_equal({ 'eth1' => [:up, nil], 'eth2' => [:up, nil] }, states)
    assert_equal 'eth1', @lw.sent.last(3).find { _1[3].request? }&.first
  end

  # Without a link event, the retry every second sees it too.
  def test_the_retry_sees_a_link_come_back
    linked { _1.links['eth2'] = :admin_down }
    assert_equal [:waiting, 'administratively down'], states['eth2']
    @lw.links['eth2'] = :running
    @s.advance(1)
    assert_equal [:up, nil], states['eth2']
  end

  def test_a_link_gone_then_made_again
    linked
    @lw.links['eth2'] = :gone
    @core.links_changed
    assert_equal [:waiting, 'not there'], states['eth2']
    @s.advance(5)
    assert_equal 1, @core.events.since(0).count { _1.message.start_with?('eth2 ') && _1.level == :warn }, 'said once'
    @lw.links['eth2'] = :running
    @core.links_changed
    assert_equal [:up, nil], states['eth2']
  end

  def test_counters_are_the_routers_and_the_daemons
    hear
    @core.receive("\x02".b, interface: 'eth1', source: PEER)
    assert_equal [1, 1], @core.counters.values_at(:received, :too_short)
  end
end
