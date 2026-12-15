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
require 'rip/daemon/config'
require 'rip/daemon/events'
require 'rip/daemon/candidate'
require 'rip/kernel/writer'

module RIP
  module Daemon
    # rip4rd without sockets or threads: the part a test runs on a manual
    # clock, as bfd4r's and ldp4r's Core. The program wraps it with the
    # event loop, the API, the sockets and netlink.
    #
    # It runs the Router the file describes, decodes what arrives, keeps
    # what it heard of each neighbor, publishes the Router's route changes
    # and findings, and hands what the Router sends to the transport, which
    # answers deliver(octets, interface:, to:, port:).
    #
    #   core = Core.new(config: c, transport: t, scheduler: s)
    #   core.start
    #   core.receive(octets, interface: 'eth1', source: '10.0.12.2', port: 520)
    class Core
      # A neighbor: a router heard on an interface (rip.md, show.neighbors).
      class Neighbor
        attr_reader :address, :interface, :first_heard, :bad_messages, :bad_entries
        attr_accessor :version, :last_heard, :messages

        def initialize(address, interface, now)
          @address = address
          @interface = interface
          @first_heard = now
          @last_heard = now
          @messages = 0
          @bad_messages = Hash.new(0)
          @bad_entries = Hash.new(0)
        end
      end

      # A message too short to read: what the daemon counts it as. It is
      # not a Validation finding, since there is no message to check.
      TOO_SHORT = :too_short
      # Seconds between tries to open an interface that is not there yet:
      # containerlab adds a container's links after it starts.
      RETRY = 1.0
      # What the transport says of a link, as a reason to wait.
      LINK_PROBLEMS = { gone: 'not there', no_carrier: 'no carrier', admin_down: 'administratively down' }.freeze
      # Why a key cannot change while rip4rd runs, by its first word: a
      # commit that changes one is refused, naming it. The rest a commit
      # applies: a redistributed route at once, an interface added or
      # taken away, and an interface's own keys by taking it down and up.
      RESTART = {
        'socket' => 'the API socket is bound once, and this request came on it',
        'timers' => 'the Router reads them once, when it is built, and every route\'s timers run on them',
        'halfway' => 'the Router reads it once, when it is built',
        'policy' => 'the Router reads it once, when it is built',
        'kernel' => 'the kernel writer is built once, when rip4rd starts, and the routes it put in carry the old metric, protocol and table'
      }.freeze

      attr_reader :config, :router, :events, :scheduler, :candidate

      # kernel: a Kernel::Netlink, or Kernel::Memory in a test; nil puts
      # nothing in the kernel.
      def initialize(config:, transport:, scheduler:, random: Random.new, events: nil, kernel: nil)
        @config = config
        @transport = transport
        @scheduler = scheduler
        @events = events || Events.new(clock: -> { scheduler.clock.wall })
        @neighbors = {}
        @own = Hash.new(0)
        @by_interface = Hash.new { |h, k| h[k] = Hash.new(0) }
        @router = Router.new(scheduler: scheduler, random: random, **config.router_options)
        @writer = kernel && Kernel::Writer.new(
          backend: kernel, scheduler: scheduler, metric: config.kernel[:metric],
          hold: config.timers.fetch(:timeout, Router::TIMERS[:timeout]),
          say: ->(level, message, data) { @events.publish(:kernel, message, level: level, data: data) }
        )
        @router.on_send { |s| send_out(s) }
        @router.on_event { |type, data| publish(type, data) }
        @waiting = {}
        @redistributed = {}
        config.interfaces.each { |name, o| bring_up(name, o) }
        config.redistribute.each { |r| originate(r) }
        @candidate = Candidate.new(self)
      end

      def now = @scheduler.now
      def wall = @scheduler.clock.wall

      # A commit: what changing to config costs, and with check false,
      # doing it. { errors:, warnings: }; with errors, nothing is done.
      def reconfigure(config, check: false)
        before = SetLines.leaves(@config.tree)
        after = SetLines.leaves(config.tree)
        errors = (before.keys | after.keys).reject { before[_1] == after[_1] }.select { RESTART.key?(_1.first) }.map do |path|
          "#{path.join(' ')} cannot change while rip4rd runs: #{RESTART[path.first]}; change the file and restart rip4rd"
        end
        was = @config.interfaces
        now = config.interfaces
        gone = was.keys - now.keys
        changed = (was.keys & now.keys).reject { was[_1] == now[_1] }
        # Keys alone change in place: a rollover keeps the interface up.
        rekeyed, moved = changed.partition { was[_1].except(:keys) == now[_1].except(:keys) }
        warnings = gone.map { "#{_1} leaves RIP: the routes learned on it are deleted" } +
                   moved.map do |n|
                     keys = (was[n].keys | now[n].keys).reject { was[n][_1] == now[n][_1] }
                     "#{n} goes down and up again for #{keys.join(', ')}: the routes learned on it are deleted, " \
                       'and its neighbors asked again'
                   end
        return { errors: errors, warnings: warnings } if check || !errors.empty?

        (gone + moved).each { leave(_1) }
        rekeyed.each { @router.rekey(_1, now[_1][:keys]) if @router.interfaces.key?(_1) }
        @config = config
        (moved + (now.keys - was.keys)).each { bring_up(_1, now[_1]) }
        routes = config.redistribute.to_h { [_1[:prefix], _1] }
        (@redistributed.keys - routes.keys).each do |prefix|
          @router.withdraw(prefix)
          @redistributed.delete(prefix)
        end
        routes.each_value { |r| originate(r) unless @redistributed[r[:prefix]] == r }
        @events.publish(:config, "commit: #{warnings.size} interface(s) changed, #{config.redistribute.size} " \
                                 'redistributed route(s)', data: { warnings: warnings })
        { errors: [], warnings: warnings }
      end

      def start
        @writer&.start
        @router.start
        @events.publish(:config, "rip4rd started: #{@config.interfaces.size} interface(s), " \
                                 "#{@config.redistribute.size} redistributed route(s)")
        try_again
      end

      # Octets that came in on interface from source, port its UDP source
      # port.
      def receive(octets, interface:, source:, port: Message::PORT)
        raise ArgumentError, "no interface #{interface}" unless @router.interfaces.key?(interface)

        n = heard(interface, source)
        @by_interface[interface][:received] += 1
        message = begin
          Message.new(octets)
        rescue ArgumentError => e
          n.bad_messages[TOO_SHORT] += 1
          @own[TOO_SHORT] += 1
          @events.publish(:finding, "#{TOO_SHORT} from #{source} on #{interface}: #{e.message}",
                          level: :warn, peer: source,
                          data: { finding: TOO_SHORT, action: :discard, interface: interface })
          return nil
        end
        n.version = message.version
        @router.receive(message, interface: interface, source: source, port: port)
        message
      end

      # rip4rd stops: its routes leave the kernel.
      def stop
        @writer&.stop
      end

      # The kernel said a link changed (LinkWatch): each interface is
      # looked at again, at once.
      def links_changed
        @writer&.links_changed
        @router.interfaces.keys.each do |name|
          why = link_problem(name)
          take_down(name, why) if why
        end
        @waiting.dup.each { |name, (o, _)| bring_up(name, o) }
      end

      # clear.routes
      def clear_routes
        learned = @router.routes.count { !_1.local? && _1.usable? }
        @router.clear
        @events.publish(:config, "clear.routes: #{learned} learned route(s) dropped, the neighbors asked again")
        { dropped: learned }
      end

      # show.routes: each route, its timer as seconds left.
      def routes
        @router.routes.map do |r|
          h = r.to_hash.except(:timeout, :garbage)
          timer = r.garbage || r.timeout
          if timer
            h[:timer] = r.garbage ? :garbage : :timeout
            h[:expires_in] = [timer.due - now, 0].max.round(3)
          end
          h[:changed] = r.changed ? true : false
          h[:kernel] = @writer.state(r.prefix) if @writer
          h
        end
      end

      # show.neighbors
      def neighbors
        @neighbors.values.map do |n|
          { address: n.address, interface: n.interface, version: n.version, messages: n.messages,
            last_heard: (now - n.last_heard).round(3), bad_messages: n.bad_messages.dup,
            bad_entries: n.bad_entries.dup }
        end
      end

      # show.interfaces: those RIP runs on, then those the file names that
      # could not be opened yet, with why.
      def interfaces
        @router.interfaces.values.map do |i|
          i.to_hash.merge(state: :up, counters: @by_interface[i.name].dup)
        end + @waiting.map do |name, (o, error)|
          { name: name, address: o[:address], state: :waiting, error: error }
        end
      end

      # show.kernel: the writer's metric, protocol, counts and refusals.
      def kernel
        @writer ? @writer.to_hash.merge(install: true) : { install: false }
      end

      # show.configuration: the running file or the candidate, each
      # secret masked.
      def configuration(params = {}) = @candidate.configuration(params)

      # One of the daemon's own counts, shown in show.counters.
      def count(name)
        @own[name] += 1
      end

      # The Router's counters and the daemon's own.
      def counters
        @router.counters.dup.merge(@own)
      end

      private

      # The interface on the Router once its link runs and its transport
      # opens it; a transport with neither link nor open, as Loopback, has
      # every interface at once.
      def bring_up(name, options)
        if (why = link_problem(name))
          return wait(name, options, why)
        end

        @transport.open(name, address: options[:address]) if @transport.respond_to?(:open)
        @router.add_interface(name, **options)
        @events.publish(:config, "#{name} opened", data: { interface: name }) if @waiting.delete(name)
      rescue SystemCallError, IOError => e
        wait(name, options, e.message)
      end

      # A redistributed route sent, or sent again with its new metric or
      # tag.
      def originate(route)
        @router.originate(route[:prefix], metric: route[:metric], tag: route.fetch(:tag, 0))
        @redistributed[route[:prefix]] = route
      end

      # An interface taken out of RIP by a commit: out of the Router, its
      # socket closed, no longer waited for.
      def leave(name)
        @router.interface_down(name) if @router.interfaces.key?(name)
        @transport.release(name) if @transport.respond_to?(:release)
        @waiting.delete(name)
      end

      # Said once for each reason it waits for.
      def wait(name, options, why)
        unless @waiting.dig(name, 1) == why
          @events.publish(:config, "#{name} cannot be opened: #{why}; tried again every #{RETRY} s",
                          level: :warn, data: { interface: name, error: why })
        end
        @waiting[name] = [options, why]
        try_again
      end

      # An interface in service whose link stops running goes down at
      # once: its network and the routes learned on it start their
      # deletion, and the other interfaces are told (3.8). Its socket is
      # closed, since a link made again has another index.
      def take_down(name, why)
        @router.interface_down(name)
        @transport.release(name) if @transport.respond_to?(:release)
        @events.publish(:config, "#{name} down: #{why}", level: :warn, data: { interface: name, error: why })
        @waiting[name] = [@config.interfaces.fetch(name), why]
        try_again
      end

      # Why the link cannot carry RIP now, or nil when it runs (measured:
      # a peer gone takes IFF_RUNNING and leaves IFF_UP).
      def link_problem(name)
        return nil unless @transport.respond_to?(:link)

        LINK_PROBLEMS[@transport.link(name)]
      end

      def try_again
        return if @waiting.empty? || @retry

        @retry = @scheduler.after(RETRY) do
          @retry = nil
          @waiting.dup.each { |name, (o, _)| bring_up(name, o) }
        end
      end

      def heard(interface, source)
        n = @neighbors[[interface, source]]
        if n.nil?
          n = @neighbors[[interface, source]] = Neighbor.new(source, interface, now)
          @events.publish(:neighbor, "#{source} heard on #{interface}", peer: source, data: { interface: interface })
        end
        n.last_heard = now
        n.messages += 1
        n
      end

      def send_out(send)
        @by_interface[send.interface][:sent] += 1
        @transport.deliver(send.message.encode, interface: send.interface, to: send.to, port: send.port)
      end

      def publish(type, data)
        if type == :finding
          finding(data)
        elsif type == :security
          security(data)
        else
          route(type, data)
          @writer&.event(type, data)
        end
      end

      def finding(data)
        f = data[:finding]
        if (n = @neighbors[[data[:interface], data[:source]]])
          (f.entry ? n.bad_entries : n.bad_messages)[f.name] += 1
        end
        @events.publish(:finding, "#{f.name} from #{data[:source]} on #{data[:interface]}: #{f.reason}",
                        level: :warn, peer: data[:source],
                        data: { finding: f.name, action: f.action, entry: f.entry, interface: data[:interface] }.compact)
      end

      # RFC 4822 5.1 (2) MUST log the last key's expiry, with the
      # interface and Key ID; the time is the event's.
      def security(d)
        text = if d[:kind] == :last_key_expired
                 "the last key of #{d[:interface]}, Key ID #{d[:key_id]}, expired: sent with still (RFC 4822 5.1)"
               else
                 "#{d[:interface]} has no key to send with yet: nothing sent on it"
               end
        @events.publish(:security, text, level: :warn, data: d)
      end

      def route(type, d)
        level = %i[down gone].include?(type) ? :warn : :info
        via = d[:next_hop] ? " via #{d[:next_hop]}" : ''
        @events.publish(:route, "#{d[:prefix]} #{type}, metric #{d[:metric]}#{via}",
                        level: level, peer: d[:from], data: d.except(:timeout, :garbage).merge(event: type))
      end
    end
  end
end
