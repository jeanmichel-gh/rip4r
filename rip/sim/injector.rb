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
require 'rip/version'
require 'rip/message'
require 'rip/router'
require 'rip/fault'
require 'rip/behaviour'
require 'rip/daemon/events'

module RIP
  module Sim
    # A request the caller can fix: HTTP 400.
    class Refused < ArgumentError; end
    # A state that refuses it for now, a neighbor already running: HTTP
    # 409.
    class Busy < StandardError; end

    # What rip4r-sim does (routescope docs/design/rip.md, "The injector,
    # rip4r-sim"): send crafted messages and catalog faults, and act as a
    # RIP neighbor on its interface, well behaved or on a RIP::Behaviour
    # script, with routes it is told to advertise.
    #
    # It runs on one thread with its scheduler, as rip4rd's Core: the HTTP
    # API calls it through a Runtime::Loop. +wire+ answers
    # deliver(octets, interface:, to:, port:) and craft(octets,
    # interface:, local:, to:, port:, source_port:, source:, ttl:), and
    # open(interface, address:) and release(interface) for the neighbor:
    # a Sim::Wire, or a fake in tests.
    class Injector
      GROUP = Router::MULTICAST
      # action => the body keys it takes. Unknown keys are refused by name.
      ACTIONS = {
        'send' => %w[to port source source_port ttl octets command version must_be_zero entries auth sign],
        'fault' => %w[case to],
        'neighbor' => %w[routes behaviour after period prefix metric timers cost send receive split_horizon
                         password keys],
        'behave' => %w[name after period prefix metric],
        'routes' => %w[add withdraw],
        'stop' => %w[script]
      }.freeze
      # The neighbor's Router: its timers, and its interface's switches.
      TIMER_KEYS = %w[update timeout garbage].freeze
      EVENT_KINDS = %i[send fault neighbor behave routes stop route finding security overflow].freeze
      # What each Validation action means for the receiver of a fault.
      EXPECT = {
        discard: 'the message is discarded, and counted',
        ignore_entry: 'that entry is ignored, and the correct one after it learned',
        use_sender: 'the route is learned through the sender',
        accept: 'the message is accepted',
        record: 'the RFC does not say; what the receiver does is recorded'
      }.freeze
      # The received messages kept for /api/received.
      KEPT = 100

      attr_reader :events, :interface, :address, :length

      # address: the sim's own, with its length, as 10.0.12.2/24. port:
      # the RIP port, 520 but in tests.
      def initialize(wire:, scheduler:, interface:, address:, port: Message::PORT, random: Random.new, events: nil)
        @wire = wire
        @scheduler = scheduler
        @interface = interface
        @address, len = address.split('/')
        @length = Integer(len)
        @port = port
        @random = random
        @events = events || Daemon::Events.new(clock: -> { scheduler.clock.wall }, kinds: EVENT_KINDS)
        @started = now
        @sent = { send: 0, fault: Hash.new(0), neighbor: 0 }
        @received = { messages: 0, undecoded: 0, last: [] }
        @neighbor = nil
      end

      def cidr = "#{@address}/#{@length}"

      def act(action, body)
        keys = ACTIONS.fetch(action) { raise Refused, "unknown action #{action}; one of #{ACTIONS.keys.join(', ')}" }
        unknown = body.keys - keys
        raise Refused, "#{action} takes #{keys.join(', ')}; not #{unknown.join(', ')}" unless unknown.empty?

        __send__("do_#{action}", body)
      end

      def status
        { version: RIP::VERSION, interface: @interface, address: cidr, port: @port,
          uptime: (now - @started).round(1), neighbor: neighbor_row }
      end

      def sent
        { send: @sent[:send], fault: @sent[:fault].dup, neighbor: @sent[:neighbor] }
      end

      def received
        { messages: @received[:messages], undecoded: @received[:undecoded], last: @received[:last].dup }
      end

      # What it can send: the actions, the fault catalog and the
      # behaviours.
      def catalog
        { actions: ACTIONS,
          faults: Fault.catalog.map do |e|
            e.except(:build).merge(context: plain(e[:context]), expect: EXPECT.fetch(e[:action]),
                                   sent: !e[:ripng])
          end,
          behaviours: Behaviour::SCRIPTS.map do |name, (does, expect, rfc)|
            { name: name, description: does, expect: expect, rfc: "RFC #{rfc}" }
          end }
      end

      def events_since(params)
        n = Integer(params.fetch('since', 0))
        { seq: @events.seq, events: @events.since(n).map(&:to_h) }
      rescue ArgumentError
        raise Refused, "since: #{params['since'].inspect} is not a sequence number"
      end

      # A message from the wire, on the neighbor's socket: counted, the
      # last ones kept, and given to the neighbor.
      def receive(octets, interface:, source:, port:)
        @received[:messages] += 1
        message = begin
          Message.new(octets)
        rescue ArgumentError
          @received[:undecoded] += 1
          nil
        end
        keep(octets, message, source, port)
        return unless message && @neighbor && interface == @interface

        @neighbor[:router].receive(message, interface: interface, source: source, port: port)
      end

      private

      def now
        @scheduler.now
      end

      # One message, any field, from any port and source, with any TTL.
      def do_send(b)
        raise Refused, 'octets are sent as they are: sign takes a message from fields' if b.key?('octets') && b.key?('sign')
        raise Refused, 'auth or sign, not both: sign makes the authentication entry' if b.key?('auth') && b.key?('sign')

        octets = if b.key?('octets')
                   hex(b['octets'])
                 elsif b.key?('sign')
                   signed(b)
                 else
                   message(b).encode
                 end
        to = address(b, 'to', GROUP)
        port = number(b, 'port', 1..65_535, @port)
        source = b.key?('source') ? address(b, 'source', nil) : nil
        source_port = number(b, 'source_port', 1..65_535, @port)
        ttl = number(b, 'ttl', 1..255, nil)
        craft(octets, to: to, port: port, source: source, source_port: source_port, ttl: ttl)
        @sent[:send] += 1
        @events.publish(:send, "send #{octets.bytesize} octets to #{to}:#{port}",
                        data: { to: to, port: port, octets: octets.bytesize, source: source,
                                source_port: source_port, ttl: ttl }.compact)
        { sent: 1, to: to, port: port, octets: octets.bytesize, source: source || @address,
          source_port: source_port, ttl: ttl }.compact
      end

      # One catalog entry, to the group or to one receiver, from where the
      # entry says: the port, the source. Answers what the RFC expects and
      # what the receiver must be set to for the entry to mean it.
      def do_fault(b)
        name = b['case'].to_s.to_sym
        raise Refused, "case #{b['case'].inspect}: one of #{Fault.names.join(', ')}" unless Fault.names.include?(name)

        entry = Fault.entry(name)
        raise Refused, "#{name} is a RIPng message; rip4r-sim sends RIPng from rip.md's step 9" if entry[:ripng]

        to = address(b, 'to', GROUP)
        ctx = Fault.context(name, peer: @address, receiver: "#{to}/#{@length}")
        if entry[:context][:source] == :receiver && to == GROUP
          raise Refused, "#{name} is sent from the receiver's own address: give to, that address"
        end

        source = ctx[:source] == @address ? nil : ctx[:source]
        # The RIP port is the sim's own, which a test may change.
        sport = ctx[:port] == Message::PORT ? @port : ctx[:port]
        # What the receiver must have heard first: seq_decreasing's last
        # sequence number, signed with Fault::KEY.
        before = Fault.before(name)
        before.each { craft(_1, to: to, port: @port, source: source, source_port: sport) }
        craft(Fault.wire(name, peer: @address, receiver: "#{to}/#{@length}"),
              to: to, port: @port, source: source, source_port: sport)
        @sent[:fault][name] += 1
        @events.publish(:fault, "fault #{name} to #{to}", data: { to: to, case: name, action: entry[:action] })
        { sent: 1 + before.size, to: to, case: name, description: entry[:description], finding: entry[:finding],
          action: entry[:action], expect: EXPECT.fetch(entry[:action]), rfc: entry[:rfc],
          source: source || @address, source_port: sport, receiver: plain(entry[:context]),
          keys: Fault.keys(name) }.compact
      end

      # A well behaved neighbor on the interface, advertising routes; with
      # behaviour, on that script from the start.
      def do_neighbor(b)
        raise Busy, "a neighbor runs on #{@interface}; stop it first" if @neighbor

        routes = route_list(b.fetch('routes', []))
        timers = timers(b)
        name = b.key?('behaviour') ? script_name(b['behaviour']) : nil
        iface = interface_options(b)
        begin
          @wire.open(@interface, address: cidr)
        rescue SystemCallError, IOError => e
          raise Busy, "cannot receive on #{@interface} port #{@port}: #{e.message}"
        end
        options = { scheduler: @scheduler, random: @random, timers: timers }
        runner = name ? Behaviour.new(name, **script_options(b), **options) : Router.new(**options)
        router = name ? runner.router : runner
        @neighbor = { router: router, behaviour: name ? runner : nil, routes: {} }
        listen(router, runner)
        runner.add_interface(@interface, address: cidr, **iface)
        routes.each { advertise(_1) }
        @events.publish(:neighbor, "neighbor on #{@interface}#{" as #{name}" if name}",
                        data: { interface: @interface, behaviour: name, routes: routes.size }.compact)
        runner.start
        neighbor_row
      end

      # The neighbor switches to a script.
      def do_behave(b)
        raise Refused, 'no neighbor: POST /api/neighbor first' unless @neighbor
        raise Busy, "#{@neighbor[:behaviour].name} is running; stop it first" if @neighbor[:behaviour]

        name = script_name(b['name'])
        if name == :no_split_horizon
          raise Refused, 'no_split_horizon changes the interface: start it with POST /api/neighbor and behaviour'
        end

        script = Behaviour.new(name, router: @neighbor[:router], **script_options(b))
        @neighbor[:behaviour] = script
        listen(nil, script)
        @events.publish(:behave, "behave #{name}: #{script.description}", data: { name: name })
        script.start
        { behaviour: name, description: script.description, expect: script.expect, rfc: script.rfc }
      end

      # Routes the neighbor advertises: add (or change) and withdraw.
      def do_routes(b)
        raise Refused, 'no neighbor: POST /api/neighbor first' unless @neighbor

        add = route_list(b.fetch('add', []))
        gone = Array(b.fetch('withdraw', [])).map { prefix(_1) }
        missing = gone.reject { @neighbor[:routes].key?(_1) }
        raise Refused, "withdraw: #{missing.join(', ')} not advertised" unless missing.empty?

        gone.each do |p|
          @neighbor[:router].withdraw(p)
          @neighbor[:routes].delete(p)
        end
        add.each { advertise(_1) }
        @events.publish(:routes, "routes: #{add.size} added, #{gone.size} withdrawn",
                        data: { add: add.map { _1[:prefix] }, withdraw: gone })
        { added: add.map { _1[:prefix] }, withdrawn: gone, routes: @neighbor[:routes].values }
      end

      # Ends the script and the neighbor; with script: true, the script
      # only, and the neighbor goes on well behaved. A neighbor stopped
      # says nothing more: its routes time out at the receiver.
      def do_stop(b)
        return { stopped: nil } unless @neighbor

        if b['script']
          script = @neighbor[:behaviour] or return { stopped: nil }

          script.stop
          @neighbor[:behaviour] = nil
          @events.publish(:stop, "behaviour #{script.name} stopped", data: { behaviour: script.name })
          return { stopped: 'script', behaviour: script.name }
        end
        n = @neighbor
        n[:behaviour]&.stop
        # Its Router's timers run on, and send nothing: what it sends is
        # dropped once it is not the neighbor.
        @neighbor = nil
        n[:router].interface_down(@interface)
        @wire.release(@interface)
        @events.publish(:stop, "neighbor on #{@interface} stopped", data: { interface: @interface })
        { stopped: 'neighbor', interface: @interface }
      end

      # What the neighbor sends goes out: the Router's own sends while no
      # script runs, the script's while it does. Its routes and what it
      # finds in what it hears are events.
      def listen(router, script)
        n = @neighbor
        router&.on_send { |s| out(s) if @neighbor.equal?(n) && n[:behaviour].nil? }
        router&.on_event { |type, data| router_event(type, data) if @neighbor.equal?(n) }
        return unless script.is_a?(Behaviour)

        script.on_send { |s| out(s) if @neighbor.equal?(n) && n[:behaviour].equal?(script) }
      end

      def out(send)
        @wire.deliver(send.message.encode, interface: send.interface, to: send.to, port: send.port)
        @sent[:neighbor] += 1
      end

      def router_event(type, data)
        if type == :security
          @events.publish(:security, "#{data[:interface]}: #{data[:kind]}#{" (Key ID #{data[:key_id]})" if data[:key_id]}",
                          level: :warn, data: data)
        elsif type == :finding
          f = data[:finding]
          @events.publish(:finding, "#{f.name} from #{data[:source]}: #{f.reason}",
                          level: :warn, peer: data[:source], data: { finding: f.name, action: f.action })
        else
          @events.publish(:route, "#{data[:prefix]} #{type}, metric #{data[:metric]}",
                          peer: data[:from], data: data.except(:timeout, :garbage).merge(event: type))
        end
      end

      def advertise(route)
        @neighbor[:router].originate(route[:prefix], metric: route[:metric], tag: route[:tag])
        @neighbor[:routes][route[:prefix]] = route
      end

      def craft(octets, to:, port:, source:, source_port:, ttl: nil)
        @wire.craft(octets, interface: @interface, local: @address, to: to, port: port, source: source,
                            source_port: source_port, ttl: ttl)
      rescue SystemCallError => e
        raise Busy, "the kernel refused the send: #{e.message}#{' (a forged source needs root)' if source}"
      end

      def keep(octets, message, source, port)
        row = { from: source, port: port, octets: octets.bytesize }
        if message
          row.merge!(command: message.command, version: message.version,
                     entries: message.entries.map { _1.to_hash.slice(:prefix, :address, :metric, :next_hop) })
        end
        @received[:last] << row
        @received[:last].shift if @received[:last].size > KEPT
      end

      def neighbor_row
        return nil unless @neighbor

        r = @neighbor[:router]
        { interface: @interface, behaviour: @neighbor[:behaviour]&.name, advertised: @neighbor[:routes].values,
          routes: r.routes.map(&:to_hash), counters: r.counters.dup, next_update: r.next_update&.round(3),
          **r.interfaces[@interface].to_hash.slice(:auth, :keys) }
      end

      # A message from a send's fields, signed as sign says: an object of
      # key_id, algorithm, key and sequence. The sim's test key is
      # Fault::KEY; any other key a test gives is used as given.
      def signed(b)
        s = b['sign']
        raise Refused, 'sign: an object of key_id, algorithm, key and sequence' unless s.is_a?(Hash)

        s = s.transform_keys(&:to_s)
        unknown = s.keys - %w[key_id algorithm key sequence]
        raise Refused, "sign takes key_id, algorithm, key, sequence; not #{unknown.join(', ')}" unless unknown.empty?

        sa = KeyChain.options(s.fetch('key_id', 1).to_s => s.slice('algorithm', 'key')).first
        sequence = number(s, 'sequence', 0..0xffff_ffff, 0)
        SecurityAssociation.new(**sa).sign(message(b.merge('auth' => { 'type' => 'crypto' })), sequence: sequence)
      rescue ArgumentError => e
        raise Refused, "sign: #{e.message}"
      end

      # A message from a send's fields: a response of version 2 with no
      # entries unless told.
      def message(b)
        h = { command: (b['command'] || 'response'), version: b.fetch('version', 2),
              must_be_zero: b.fetch('must_be_zero', 0), entries: Array(b.fetch('entries', [])) }
        h[:command] = h[:command].to_sym if h[:command].is_a?(String)
        h[:entries] = h[:entries].map do |e|
          raise Refused, "entries: #{e.inspect} is not an object" unless e.is_a?(Hash)

          e.transform_keys(&:to_sym)
        end
        if b.key?('auth')
          raise Refused, 'auth: an object, as {"type":"password","password":"secret"}' unless b['auth'].is_a?(Hash)

          a = b['auth'].transform_keys(&:to_sym)
          a[:type] = a[:type].to_sym if a[:type].is_a?(String)
          h[:auth] = a
        end
        Message.new(h)
      rescue ArgumentError, TypeError, KeyError => e
        raise Refused, e.message
      end

      def route_list(list)
        raise Refused, "routes: #{list.inspect} is not a list" unless list.is_a?(Array)

        list.map do |r|
          r = { 'prefix' => r } if r.is_a?(String)
          raise Refused, "route #{r.inspect}: an object with prefix, metric and tag" unless r.is_a?(Hash)

          unknown = r.keys - %w[prefix metric tag]
          raise Refused, "route takes prefix, metric, tag; not #{unknown.join(', ')}" unless unknown.empty?

          metric = number(r, 'metric', 1..15, 1)
          { prefix: prefix(r['prefix']), metric: metric, tag: number(r, 'tag', 0..65_535, 0) }
        end
      end

      def prefix(text)
        a = IPAddr.new(text.to_s)
        raise Refused, "#{text.inspect} is not an IPv4 prefix" unless a.ipv4? && text.to_s.include?('/')

        "#{a}/#{a.prefix}"
      rescue IPAddr::Error
        raise Refused, "#{text.inspect} is not a prefix"
      end

      def timers(b)
        t = b.fetch('timers', {})
        raise Refused, "timers: #{t.inspect} is an object of #{TIMER_KEYS.join(', ')}" unless t.is_a?(Hash)

        unknown = t.keys - TIMER_KEYS
        raise Refused, "timers takes #{TIMER_KEYS.join(', ')}; not #{unknown.join(', ')}" unless unknown.empty?

        t.to_h do |k, v|
          raise Refused, "timers: #{k} #{v.inspect} is not a number of seconds above 0" unless v.is_a?(Numeric) && v.positive?

          [k.to_sym, v.to_f]
        end
      end

      def interface_options(b)
        o = {}
        o[:cost] = number(b, 'cost', 1..15, 1) if b.key?('cost')
        %w[send receive split_horizon].each { |k| o[k.to_sym] = b[k].to_s.to_sym if b.key?(k) }
        o[:password] = b['password'].to_s if b.key?('password')
        o[:keys] = KeyChain.options(b['keys']) if b.key?('keys')
        Router::Interface.new(@interface, address: cidr, **o)
        o
      rescue ArgumentError => e
        raise Refused, e.message
      end

      def script_options(b)
        o = { after: seconds(b, 'after', 1.0) }
        o[:period] = seconds(b, 'period', nil) if b.key?('period')
        o[:prefix] = prefix(b['prefix']) if b.key?('prefix')
        o[:metric] = number(b, 'metric', 1..15, 1) if b.key?('metric')
        o
      end

      def script_name(text)
        name = text.to_s.to_sym
        return name if Behaviour::SCRIPTS.key?(name)

        raise Refused, "behaviour #{text.inspect}: one of #{Behaviour::SCRIPTS.keys.join(', ')}"
      end

      def address(body, key, default)
        return default unless body.key?(key)

        a = IPAddr.new(body[key].to_s)
        raise Refused, "#{key}: #{body[key].inspect} is not an IPv4 address" unless a.ipv4? && a.prefix == 32

        a.to_s
      rescue IPAddr::Error
        raise Refused, "#{key}: #{body[key].inspect} is not an address"
      end

      def number(body, key, range, default)
        return default unless body.key?(key)

        v = body[key]
        raise Refused, "#{key}: #{v.inspect} is not a whole number in #{range}" unless v.is_a?(Integer) && range.cover?(v)

        v
      end

      def seconds(body, key, default)
        return default unless body.key?(key)

        v = body[key]
        raise Refused, "#{key}: #{v.inspect} is not a number of seconds" unless v.is_a?(Numeric) && v >= 0

        v.to_f
      end

      def hex(text)
        unless text.is_a?(String) && text.match?(/\A(\h\h)*\z/)
          raise Refused, "octets: #{text.inspect} is not an even number of hex digits"
        end

        [text].pack('H*')
      end

      # A context as JSON gives it: a verify block is said, not sent.
      def plain(context)
        context.to_h { |k, v| [k, v.respond_to?(:call) ? 'a digest it takes as good' : v] }
      end
    end
  end
end
