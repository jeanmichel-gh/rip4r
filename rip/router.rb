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
require_relative 'codec'
require_relative 'entry'
require_relative 'auth'
require_relative 'message'
require_relative 'validation'
require_relative 'security_association'
require_relative 'classful'

module RIP
  # The route table, input processing and output processing of RFC 2453
  # 3.8 to 3.10, for RIP-1 and RIP-2 (routescope docs/design/rip.md,
  # "RIP::Router").
  #
  # A Router has no socket, thread or clock of its own. It is given a
  # scheduler on a clock (RIP::Runtime), and is told what arrives:
  #
  #   router = RIP::Router.new(scheduler: scheduler, random: Random.new(1))
  #   router.add_interface('eth1', address: '10.0.12.1/24')
  #   router.on_send  { |send| ... }        # a Send: interface, to, port, message
  #   router.on_event { |type, data| ... }  # route changes and findings
  #   router.start
  #   router.receive(message, interface: 'eth1', source: '10.0.12.2')
  #   scheduler.advance(30)                 # the timers run on the clock
  #
  # The events a kernel writer needs are :add, :change, :down and :gone.
  # A route is in service while its metric is below 16: :add puts it in,
  # :change moves it, :down takes it out and :gone is its removal from
  # the table, 120 s after :down (3.8). :down says why in reason, one of
  # REASONS. :finding carries what
  # RIP::Validation found in a received message.
  class Router
    INFINITY = 16
    # Why a route starts its deletion: its timeout, a metric 16 from the
    # router it came from, its interface stopped, a local route withdrawn,
    # or clear.
    REASONS = %i[timeout unreachable interface_down withdrawn cleared].freeze
    MULTICAST = '224.0.0.9'
    BROADCAST = '255.255.255.255'

    # The RFC's timers (3.8, 3.10.1). jitter is the share of the update
    # interval the update timer moves by, each way, each time it is set:
    # one sixth gives the RFC's "+/- 0 to 5 seconds" at 30 s.
    TIMERS = { update: 30.0, timeout: 180.0, garbage: 120.0, jitter: 1.0 / 6, triggered: (1.0..5.0) }.freeze

    SPLIT_HORIZON = %i[none simple poisoned_reverse].freeze
    SEND = %i[rip1 rip2 compat none].freeze
    RECEIVE = %i[rip1 rip2 both none].freeze

    # A route of the table (3.4, 3.8). from is the router it came from,
    # whose updates alone refresh it; next_hop is where packets go, which
    # RIP-2's Next Hop may make another router (4.4). A local route,
    # connected or redistributed, has neither.
    class Route
      attr_accessor :prefix, :metric, :next_hop, :interface, :from, :tag, :kind, :changed, :refreshed,
                    :timeout, :garbage

      def initialize(prefix:, metric:, kind:, next_hop: nil, interface: nil, from: nil, tag: 0)
        @prefix = prefix
        @metric = metric
        @kind = kind
        @next_hop = next_hop
        @interface = interface
        @from = from
        @tag = tag
        @changed = true
      end

      def usable?
        @metric < INFINITY
      end

      def local?
        @kind != :rip
      end

      def deleting?
        !@garbage.nil?
      end

      # The route as the kernel and an API see it. The timers are given
      # as the clock time they fire.
      def to_hash
        h = { prefix: @prefix, metric: @metric, kind: @kind }
        h[:next_hop] = @next_hop if @next_hop
        h[:interface] = @interface if @interface
        h[:from] = @from if @from
        h[:tag] = @tag unless @tag.zero?
        h[:changed] = true if @changed
        h[:timeout] = @timeout.due if @timeout
        h[:garbage] = @garbage.due if @garbage
        h
      end

      def forwarding
        [@metric < INFINITY, @next_hop, @interface]
      end
    end

    # An interface RIP runs on (3.10, 5.1). address is the router's own
    # address with its prefix length, "10.0.12.1/24".
    #
    #   cost           added to what arrives on it, and the metric of its
    #                  network (3.4, 3.9.2)
    #   send           :rip2 multicast, :rip1 broadcast, :compat RIP-2
    #                  broadcast with RIP-1's rules (4.3, 5.1), or :none
    #   receive        :rip1, :rip2, :both or :none (5.1)
    #   split_horizon  :none, :simple or :poisoned_reverse (3.4.3)
    #   password       simple password authentication (5.2)
    #   keys           keyed digests (RFC 4822): a KeyChain, or the
    #                  security associations to make one of, as
    #                  SecurityAssociations or their keywords' Hashes
    class Interface
      attr_reader :name, :address, :length, :cost, :send, :receive, :split_horizon, :password, :keys

      def initialize(name, address:, cost: 1, send: :rip2, receive: :both, split_horizon: :poisoned_reverse,
                     password: nil, keys: nil)
        @name = name
        @address, len = address.split('/')
        @length = Integer(len || 32)
        @cost = Integer(cost)
        @send = check(send, SEND, :send)
        @receive = check(receive, RECEIVE, :receive)
        @split_horizon = check(split_horizon, SPLIT_HORIZON, :split_horizon)
        @password = password
        @keys = keys.nil? || keys.is_a?(KeyChain) ? keys : KeyChain.new(keys)
        raise ArgumentError, "cost #{@cost} is not 1 to 15" unless @cost.between?(1, 15)
        raise ArgumentError, "interface #{name}: a password or keys, not both" if @password && @keys
      end

      def cidr
        "#{@address}/#{@length}"
      end

      def network
        "#{IPAddr.new(cidr)}/#{@length}"
      end

      def broadcast
        return BROADCAST if @length >= 31

        IPAddr.new(network).to_range.last.to_s
      end

      # RIP-1's rules apply to what is sent (4.3).
      def rip1_rules?
        %i[rip1 compat].include?(@send)
      end

      def to_hash
        h = { name: @name, address: cidr, cost: @cost, send: @send, receive: @receive,
              split_horizon: @split_horizon }
        h[:auth] = :password if @password
        if @keys
          h[:auth] = :crypto
          h[:keys] = @keys.to_hash
        end
        h
      end

      # New keys, in place (RFC 4822 3.1: "Manual deletion of active
      # Security Associations MUST be supported"): a rollover does not take
      # the interface down. nil takes them all away.
      def rekey(keys)
        keys = keys.nil? || keys.is_a?(KeyChain) ? keys : KeyChain.new(keys)
        raise ArgumentError, "interface #{@name}: a password or keys, not both" if @password && keys

        @keys = keys
      end

      # What Validation.check is told: :password, :crypto or nil.
      def auth
        (@password && :password) || (@keys && :crypto)
      end

      private

      def check(value, allowed, what)
        raise ArgumentError, "#{what} #{value.inspect} is not one of #{allowed.inspect}" unless allowed.include?(value)

        value
      end
    end

    # What to send: a message, from this interface to an address and port.
    Send = Struct.new(:interface, :to, :port, :message)

    # next_update is the clock time the regular update is due, nil
    # before start.
    attr_reader :scheduler, :interfaces, :counters, :policy, :next_update

    def initialize(scheduler:, random: Random.new, timers: {}, halfway: true, policy: :rfc)
      @scheduler = scheduler
      @random = random
      @timers = TIMERS.merge(timers)
      @halfway = halfway
      raise ArgumentError, "unknown policy #{policy.inspect}" unless Validation::POLICIES.include?(policy)

      @policy = policy
      @interfaces = {}
      @routes = {}
      @senders = []
      @listeners = []
      @counters = Hash.new(0)
      @started = false
      # RFC 4822: the last sequence number received, by interface and
      # sender, then Key ID (2.3.2 (7)); the next one to send, by
      # interface and Key ID (2.2); the security events said, so each is
      # said once (5.1).
      @received_sequence = {}
      @sent_sequence = Hash.new(0)
      @said = {}
    end

    def on_send(&block)
      @senders << block
      self
    end

    def on_event(&block)
      @listeners << block
      self
    end

    def now
      @scheduler.now
    end

    # The routes, in prefix order.
    def routes
      @routes.values.sort_by { |r| sort_key(r.prefix) }
    end

    def route(prefix)
      @routes[prefix]
    end

    def to_hash
      { interfaces: @interfaces.values.map(&:to_hash), routes: routes.map(&:to_hash), counters: @counters.dup }
    end

    # message as the interface would send it: signed, with the next
    # sequence number, when it has keys; nil when it has none to send
    # with. For what rewrites a message the Router made, as a behaviour
    # script does: the digest must cover what goes out.
    def sign(interface, message)
      signed(@interfaces.fetch(interface) { raise ArgumentError, "no interface #{interface}" }, message)
    end

    # An interface's keys changed in place (Interface#rekey). The
    # sequence numbers sent and received go on: a Key ID kept keeps its
    # count.
    def rekey(name, keys)
      @interfaces.fetch(name) { raise ArgumentError, "no interface #{name}" }.rekey(keys)
      @said.delete(name)
    end

    # The routes for a reader: each one's running timer by name, and the
    # seconds it has left, in place of when it is due on our own clock.
    def rows
      routes.map do |r|
        h = r.to_hash.except(:timeout, :garbage)
        if (timer = r.garbage || r.timeout)
          h[:timer] = r.garbage ? :garbage : :timeout
          h[:expires_in] = [timer.due - now, 0].max.round(3)
        end
        h
      end
    end

    # An interface, and its network as a connected route at its cost
    # (3.4: "The metric for a directly-connected network is set to the
    # cost of that network").
    def add_interface(name, **options)
      raise ArgumentError, "interface #{name} is there already" if @interfaces.key?(name)

      iface = Interface.new(name, **options)
      @interfaces[name] = iface
      install_local(iface.network, metric: iface.cost, kind: :connected, interface: name)
      # After start, as at start: ask its neighbors for their tables (3.9.1).
      ask_tables([iface]) if @started
      iface
    end

    # The interface stops: its network and the routes learned on it start
    # their deletion (3.8), so the other interfaces are told.
    def interface_down(name)
      iface = @interfaces.delete(name) or raise ArgumentError, "no interface #{name}"
      @routes.each_value { |r| delete(r, :interface_down) if r.interface == iface.name }
    end

    # A route RIP did not learn, a redistributed static or kernel route,
    # sent with its configured metric (rip.md).
    def originate(prefix, metric: 1, kind: :static, tag: 0)
      raise ArgumentError, "kind #{kind.inspect}" unless %i[static kernel].include?(kind)
      raise ArgumentError, "metric #{metric} is not 1 to 15" unless Integer(metric).between?(1, 15)

      install_local(normal(prefix), metric: Integer(metric), kind: kind, tag: tag)
    end

    # A redistributed route goes: it is sent with metric 16 until it is
    # collected (3.8).
    def withdraw(prefix)
      r = @routes[normal(prefix)]
      raise ArgumentError, "no local route #{prefix}" unless r&.local?

      delete(r, :withdrawn)
    end

    # Ask every neighbor for its table, and start the update timer
    # (3.9.1, 3.8).
    def start
      return if @started

      @started = true
      ask_tables
      schedule_update
      trigger if @routes.each_value.any?(&:changed)
    end

    # The whole table on every interface now, as a regular update sends
    # it, with the update timer and the change flags left as they are.
    # For a neighbor that sends more than the RFC's timers would
    # (RIP::Behaviour's poison and storm).
    def send_table
      broadcast(routes)
    end

    # clear.routes: every learned route starts its deletion, so the
    # neighbors hear it go, and every neighbor is asked for its table
    # again (3.9.1). A route in deletion takes any lower metric, so the
    # answers bring the routes back at once. Local routes stay.
    def clear
      @routes.each_value { |r| delete(r, :cleared) unless r.local? }
      ask_tables if @started
    end

    # What arrived on an interface. port is the UDP source port, source
    # the IP source address.
    def receive(message, interface:, source:, port: Message::PORT)
      iface = @interfaces.fetch(interface) { raise ArgumentError, "no interface #{interface}" }
      @counters[:received] += 1
      findings = Validation.check(message, port: port, source: source, connected: [iface.network],
                                           own: own_addresses, receive: iface.receive, **auth_context(iface, source))
      findings.each { |f| emit(:finding, { interface: interface, source: source, finding: f }) }
      if Validation.discard?(findings, @policy)
        @counters[:discarded] += 1
        return
      end
      # 2.3.2 (7): the last sequence number, for this association and
      # sender, once the message is accepted.
      if iface.keys && message.auth.is_a?(Auth::Crypto)
        (@received_sequence[[interface, source]] ||= {})[message.auth.key_id] = message.auth.sequence
      end

      if message.request?
        request(message, iface, source, port)
      elsif message.response?
        response(message, iface, source, findings)
      end
    end

    private

    def ask_tables(interfaces = @interfaces.values)
      interfaces.each do |iface|
        next if iface.send == :none

        version = iface.send == :rip1 ? 1 : 2
        request = Message.new(command: :request, version: version, auth: auth_of(iface, version),
                              entries: [{ afi: 0, metric: INFINITY }])
        emit_send(iface, destination(iface), Message::PORT, request)
      end
    end

    def emit(type, data)
      @listeners.each { |l| l.call(type, data) }
    end

    def emit_send(iface, to, port, message)
      message = signed(iface, message) or return
      @counters[:sent] += 1
      @senders.each { |s| s.call(Send.new(iface.name, to, port, message)) }
    end

    # What Validation.check is told of an interface's authentication. With
    # keys, the Key IDs accepted now, a digest checked by the association
    # its Key ID names alone (RFC 4822 3.2), the sender's last sequence
    # numbers, and whether its connectivity was lost: no route from it in
    # service (2.3.2 (6)).
    def auth_context(iface, source)
      case iface.auth
      when :password then { auth: :password, password: iface.password }
      when :crypto
        at = wall
        { auth: :crypto, key_ids: iface.keys.key_ids(at),
          verify: ->(m) { iface.keys.for_receive(m.auth.key_id, at)&.verify(m.encode) || false },
          last_sequence: @received_sequence[[iface.name, source]], lost: lost?(source) }
      else { auth: nil }
      end
    end

    # The time of day, from the scheduler's clock, for the lifetimes of
    # security associations (RFC 4822 2.2: "the day and time").
    def wall
      @scheduler.clock.wall
    end

    def lost?(source)
      @routes.each_value.none? { |r| r.from == source && r.metric < INFINITY }
    end

    # A version 2 message on an interface with keys, signed with the
    # association to send with now and its next sequence number: from 0,
    # one more each message, as a router that kept no count must start
    # (2.3.2), and never above the field's largest (2.2: it "MUST NOT
    # decrease"). nil, and nothing sent, when no association has begun.
    def signed(iface, message)
      return message unless iface.keys && message.version >= 2

      sa, expired = iface.keys.for_send(wall)
      unless sa
        @counters[:unsigned] += 1
        security(iface, :no_key, nil)
        return nil
      end
      expired ? security(iface, :last_key_expired, sa.key_id) : @said.delete(iface.name)
      key = [iface.name, sa.key_id]
      sequence = @sent_sequence[key]
      @sent_sequence[key] = [sequence + 1, 0xffff_ffff].min
      Message.new(sa.sign(message, sequence: sequence))
    end

    # A security event, once until the interface sends with a valid key
    # again: no association has begun, or the last one expired and is
    # used still (RFC 4822 5.1 (2), which MUST log it).
    def security(iface, kind, key_id)
      return if @said[iface.name] == [kind, key_id]

      @said[iface.name] = [kind, key_id]
      emit(:security, { interface: iface.name, kind: kind, key_id: key_id }.compact)
    end

    def own_addresses
      @interfaces.each_value.map(&:address)
    end

    def destination(iface)
      iface.send == :rip2 ? MULTICAST : iface.broadcast
    end

    # The authentication entry a message is built with. With keys, a
    # placeholder that holds the entry's place, signed on its way out.
    def auth_of(iface, version)
      return nil unless iface.auth && version >= 2
      return { type: :password, password: iface.password } if iface.password

      { type: :crypto }
    end

    def normal(prefix)
      address, len = prefix.split('/')
      len = Integer(len || 32)
      "#{IPAddr.new(address).mask(len)}/#{len}"
    end

    def sort_key(prefix)
      address, len = prefix.split('/')
      [IPAddr.new(address).to_i, Integer(len)]
    end

    # --- the table ---------------------------------------------------

    def install_local(prefix, metric:, kind:, interface: nil, tag: 0)
      old = @routes[prefix]
      cancel(old) if old
      was = old&.forwarding
      r = Route.new(prefix: prefix, metric: metric, kind: kind, interface: interface, tag: tag)
      @routes[prefix] = r
      emit(was && was[0] ? :change : :add, r.to_hash)
      trigger if @started
      r
    end

    def cancel(route)
      route.timeout&.cancel
      route.garbage&.cancel
      route.timeout = route.garbage = nil
    end

    # (Re)initialise the timeout (3.8), and clear a deletion under way.
    def refresh(route)
      cancel(route)
      route.refreshed = now
      route.timeout = @scheduler.after(@timers[:timeout]) do
        @counters[:timeouts] += 1
        delete(route, :timeout)
      end
    end

    # The deletion process (3.8): metric 16, the garbage-collection
    # timer, the change flag, a triggered update. It starts "only when
    # the metric is first set to infinity" (3.9.2): a route already in
    # deletion keeps its deadline, and its reason, whatever asks again.
    def delete(route, reason)
      return if route.deleting?

      route.timeout&.cancel
      route.timeout = nil
      route.metric = INFINITY
      route.changed = true
      route.garbage = @scheduler.after(@timers[:garbage]) do
        @routes.delete(route.prefix) if @routes[route.prefix].equal?(route)
        emit(:gone, route.to_hash.except(:garbage))
      end
      emit(:down, route.to_hash.merge(reason: reason))
      trigger
    end

    # --- input -------------------------------------------------------

    # 3.9.2, for each entry that passed validation.
    def response(message, iface, source, findings)
      skip = findings.select { |f| f.entry && Validation.action(f, @policy) == :ignore_entry }.map(&:entry)
      sender = findings.select { |f| f.entry && Validation.action(f, @policy) == :use_sender }.map(&:entry)
      message.entries.each_with_index do |entry, i|
        next @counters[:entries_ignored] += 1 if skip.include?(i) || entry.afi != Entry::AFI_INET

        prefix = prefix_of(entry, message.version, iface) or next @counters[:entries_ignored] += 1
        next_hop = entry.is_a?(Entry::V2) && entry.next_hop != '0.0.0.0' && !sender.include?(i) ? entry.next_hop : source
        tag = entry.is_a?(Entry::V2) ? entry.tag : 0
        learn(prefix, [entry.metric + iface.cost, INFINITY].min, next_hop, iface, source, tag)
      end
    end

    # The destination of an entry. RIP-1 gives no mask, and neither does
    # a RIP-2 mask of zero (4.3): the receiver works it out (3.7). A
    # RIP-2 mask that is not contiguous is ignored. Host bits past the
    # mask are cleared.
    def prefix_of(entry, version, iface)
      if version >= 2 && entry.is_a?(Entry::V2) && !(entry.mask == '0.0.0.0' && entry.address != '0.0.0.0')
        len = entry.length or return nil
      else
        len = Classful.receive_length(entry.address, iface.cidr)
      end
      "#{IPAddr.new(entry.address).mask(len)}/#{len}"
    end

    def learn(prefix, metric, next_hop, iface, from, tag)
      r = @routes[prefix]
      # A network of our own, or one we redistribute, is never replaced
      # while it is in service. Withdrawn, or its interface down, it is in
      # deletion at metric 16, and a lower metric from another router
      # replaces it at once (3.9.2), as it would a learned route.
      return if r&.local? && !r.deleting?

      if r.nil?
        return if metric >= INFINITY

        r = Route.new(prefix: prefix, metric: metric, kind: :rip, next_hop: next_hop, interface: iface.name,
                      from: from, tag: tag)
        @routes[prefix] = r
        refresh(r)
        emit(:add, r.to_hash)
        return trigger
      end

      same = r.from == from
      # A route in deletion has no timeout to refresh; a usable metric
      # makes it a new route (3.8).
      refresh(r) if same && !r.deleting?
      better = metric < r.metric
      differs = same && (metric != r.metric || next_hop != r.next_hop || iface.name != r.interface || tag != r.tag)
      halfway = !same && @halfway && metric == r.metric && metric < INFINITY && !r.deleting? &&
                now - r.refreshed >= @timers[:timeout] / 2
      return unless better || differs || halfway

      @counters[:halfway] += 1 if halfway
      adopt(r, metric, next_hop, iface, from, tag)
    end

    def adopt(route, metric, next_hop, iface, from, tag)
      was = route.forwarding
      route.kind = :rip
      route.next_hop = next_hop
      route.interface = iface.name
      route.from = from
      route.tag = tag
      if metric >= INFINITY
        delete(route, :unreachable)
      else
        route.metric = metric
        route.changed = true
        refresh(route)
        emit(was[0] ? :change : :add, route.to_hash)
        trigger
      end
    end

    # 3.9.1. The whole table goes through output processing; specific
    # entries are answered as they are, without split horizon. The
    # answer has the request's version.
    def request(message, iface, source, port)
      return if message.entries.empty?

      version = message.version >= 2 ? 2 : 1
      @counters[:requests] += 1
      if message.whole_table?
        rip1 = version == 1 || iface.send == :compat
        return chunks(table_entries(iface, routes, version, rip1), iface, version).each do |m|
          emit_send(iface, source, port, m)
        end
      end

      entries = message.entries.map do |e|
        r = e.afi == Entry::AFI_INET && (prefix = prefix_of(e, version, iface)) && @routes[prefix]
        e.to_hash.merge(metric: r ? r.metric : INFINITY)
      end
      entries.each_slice(max_entries(iface, version)) do |slice|
        emit_send(iface, source, port, Message.new(command: :response, version: version,
                                                   auth: auth_of(iface, version), entries: slice))
      end
    end

    # --- output ------------------------------------------------------

    def schedule_update
      interval = @timers[:update]
      offset = (@random.rand * 2 - 1) * @timers[:jitter] * interval
      @next_update = now + interval + offset
      @update_timer = @scheduler.at(@next_update) { regular_update }
    end

    # The regular update: the whole table on every interface (3.8). It
    # says everything a triggered update would, so the change flags are
    # cleared after it too.
    def regular_update
      @counters[:updates] += 1
      broadcast(routes)
      clear_changes
      schedule_update
    end

    # A change asks for a triggered update (3.10.1): at once, or when the
    # 1 to 5 s after the last one are over, and not at all when the
    # regular update comes first.
    def trigger
      @trigger_pending = true
      return unless @started && @trigger_timer.nil?

      at = [now, @hold_until || now].max
      return @counters[:triggered_suppressed] += 1 if @next_update && @next_update <= at

      @trigger_timer = @scheduler.at(at) { triggered_update }
    end

    def triggered_update
      @trigger_timer = nil
      return unless @trigger_pending
      return @counters[:triggered_suppressed] += 1 if @next_update <= now

      @counters[:triggered] += 1
      broadcast(routes.select(&:changed))
      clear_changes
      @hold_until = now + @random.rand(@timers[:triggered])
    end

    def clear_changes
      @routes.each_value { |r| r.changed = false }
      @trigger_pending = false
    end

    def broadcast(list)
      @interfaces.each_value do |iface|
        next if iface.send == :none

        version = iface.send == :rip1 ? 1 : 2
        chunks(table_entries(iface, list, version, iface.rip1_rules?), iface, version).each do |m|
          emit_send(iface, destination(iface), Message::PORT, m)
        end
      end
    end

    # The entries for one interface (3.10.2): split horizon (3.4.3), then
    # RIP-1's rules where a RIP-1 router may hear (3.7, 4.3). A summary
    # takes the smallest metric of its subnets.
    def table_entries(iface, list, version, rip1)
      out = {}
      list.each do |r|
        metric = r.metric
        tag = r.tag
        if r.kind == :rip && r.interface == iface.name
          next if iface.split_horizon == :simple

          metric = INFINITY if iface.split_horizon == :poisoned_reverse
        end
        prefix = r.prefix
        if rip1
          what, prefix = Classful.rip1_view(r.prefix, iface.cidr)
          next @counters[:rip1_suppressed] += 1 if what == :suppress

          tag = 0 if what == :summary
        end
        out[prefix] = out.key?(prefix) ? [[out[prefix][0], metric].min, out[prefix][1]] : [metric, tag]
      end
      out.sort_by { |prefix, _| sort_key(prefix) }.map do |prefix, (metric, tag)|
        address, len = prefix.split('/')
        if version == 1
          { address: address, metric: metric }
        else
          { address: address, mask: IPAddr.new('255.255.255.255').mask(Integer(len)).to_s, tag: tag,
            metric: metric }
        end
      end
    end

    # 25 entries a message, the authentication entry among them (3.6, 4.1).
    # With a keyed digest, no more than fit in 512 octets with its trailer
    # (RFC 1058 3.1; RFC 4822 says nothing of it): FRR 10.7.1's ripd drops
    # a longer message as bad, and sends 23 routes with MD5 itself.
    def max_entries(iface, version)
      return Message::MAX_ENTRIES unless (auth = auth_of(iface, version))
      return Message::MAX_ENTRIES - 1 unless auth[:type] == :crypto

      sa, = iface.keys.for_send(wall)
      room = Message::MAX_OCTETS - Codec::HEADER - Codec::ENTRY - Auth::Crypto::TRAILER.bytesize - (sa&.length || 0)
      [Message::MAX_ENTRIES - 1, room / Codec::ENTRY].min
    end

    def chunks(entries, iface, version)
      entries.each_slice(max_entries(iface, version)).map do |slice|
        Message.new(command: :response, version: version, auth: auth_of(iface, version), entries: slice)
      end
    end
  end
end
