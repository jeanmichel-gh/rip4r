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
  # The faults a single message cannot show: a neighbor that misbehaves
  # over time (routescope docs/design/rip.md, "RIP::Fault and
  # RIP::Behaviour"), as ldp4r's LDP::Behaviour. A Behaviour is that
  # neighbor. It runs a correct Router inside and changes what the
  # Router sends, or adds to it, as its script says. It answers the
  # calls a Router does, so whatever runs Routers (the tests' Net, later
  # rip4r-sim) runs it the same.
  #
  #   peer = Behaviour.new(:silent, scheduler: scheduler)
  #   peer.add_interface('eth1', address: '10.0.12.2/24')
  #   peer.on_send { |send| ... }
  #   peer.start
  #
  # A script's timing counts from start, as after, in seconds.
  class Behaviour
    # name: [what the neighbor does, what RFC 2453 expects of us, the
    # section]
    SCRIPTS = {
      silent: ['stops sending',
               'its routes time out after 180 s, are sent with metric 16, and go 120 s later', '2453 3.8'],
      poison: ['sends every route with metric 16, again and again',
               'each route it gave us starts deletion at once and leaves the kernel; the repeats leave the ' \
               'deadline as it is', '2453 3.8, 3.9.2'],
      no_split_horizon: ['sends our routes back to us, with a real metric',
                         'when our route fails and our poison is lost, we adopt its advertisement; our ' \
                         'poisoned reverse breaks the loop at once, simple split horizon only at its timeout, ' \
                         'and with split horizon off on our side too the two count to infinity',
                         '2453 3.4.2, 3.4.3'],
      flap: ['withdraws and gives back a route every few seconds',
             'triggered updates held to one per 1 to 5 s', '2453 3.10.1'],
      equal_metric: ['sends a route at the metric we already have, while our next hop goes quiet',
                     'we switch once our route is halfway to its timeout', '2453 3.9.2'],
      storm: ['sends a full update every 100 ms',
              'our routes stay as they are, and the inputs are counted', '2453 3.9']
    }.freeze

    # Seconds between the script's acts, by script.
    PERIODS = { poison: 5.0, flap: 5.0, storm: 0.1 }.freeze

    attr_reader :name, :router

    # after   seconds from start to the script's first act
    # period  poison, flap, storm: seconds between its acts
    # prefix  flap, equal_metric: the route it withdraws and gives back,
    #         or advertises
    # metric  that route's metric
    # router  a Router already running, for rip4r-sim's /api/behave
    # Everything else is the Router's.
    def initialize(name, after: 1.0, period: nil, prefix: '10.7.0.0/16', metric: 1, router: nil, **router_options)
      raise ArgumentError, "unknown behaviour #{name.inspect}, one of #{SCRIPTS.keys.join(', ')}" unless SCRIPTS.key?(name)

      @name = name
      @after = after
      @period = period || PERIODS.fetch(name, 5.0)
      raise ArgumentError, "period #{@period} is not above 0" unless @period.positive?

      @prefix = prefix
      @metric = metric
      @router = router || Router.new(**router_options)
      @senders = []
      @silent = false
      @poison = false
      @router.on_send { |s| outgoing(s) }
    end

    def description = SCRIPTS[@name][0]
    def expect = SCRIPTS[@name][1]
    def rfc = "RFC #{SCRIPTS[@name][2]}"

    def scheduler = @router.scheduler
    def now = @router.now
    def interfaces = @router.interfaces
    def routes = @router.routes
    def route(prefix) = @router.route(prefix)
    def counters = @router.counters
    def next_update = @router.next_update
    def to_hash = @router.to_hash
    def originate(...) = @router.originate(...)
    def withdraw(...) = @router.withdraw(...)
    def interface_down(...) = @router.interface_down(...)
    def receive(...) = @router.receive(...)

    def on_send(&block)
      @senders << block
      self
    end

    def on_event(&block)
      @router.on_event(&block)
      self
    end

    # no_split_horizon: every interface sends with split horizon off.
    def add_interface(name, **options)
      options = options.merge(split_horizon: :none) if @name == :no_split_horizon
      @router.add_interface(name, **options)
    end

    # The script stops: what it scheduled does nothing more, and what the
    # Router sends goes out unchanged. The Router runs on, as rip4r-sim's
    # POST /api/stop with script leaves it.
    def stop
      @stopped = true
      @silent = false
      @poison = false
      self
    end

    def stopped? = @stopped || false

    # The Router starts, and the script from after.
    def start
      @router.originate(@prefix, metric: @metric) if @name == :flap && !@router.route(@prefix)
      @router.start
      script(now + @after)
    end

    private

    # What the script does to what the Router sends.
    def outgoing(send)
      return if @silent

      send = poisoned(send) if @poison
      return unless send

      @senders.each { |s| s.call(send) }
    end

    # With keys the Router signed the message; the poisoned one is signed
    # again, since the digest covers the metrics.
    def poisoned(send)
      m = send.message
      return send unless m.response?

      h = m.to_hash
      h[:entries] = h[:entries].map { _1.merge(metric: Router::INFINITY) }
      return Router::Send.new(send.interface, send.to, send.port, m.class.new(h)) unless m.auth.is_a?(Auth::Crypto)

      signed = @router.sign(send.interface, m.class.new(h.merge(auth: { type: :crypto })))
      signed && Router::Send.new(send.interface, send.to, send.port, signed)
    end

    def at(t, &block)
      scheduler.at(t) { block.call unless @stopped }
    end

    def script(t)
      case @name
      when :silent then at(t) { @silent = true }
      when :poison
        at(t) { @poison = true }
        every(t) { @router.send_table }
      when :storm then every(t) { @router.send_table }
      when :flap then flap(t)
      when :equal_metric then at(t) { @router.originate(@prefix, metric: @metric) }
      end
    end

    # At t and each period after, counted from t so the times do not
    # drift: 100 ms added up ten times is not one second.
    def every(t, n = 0, &block)
      at(t + n * @period) do
        block.call
        every(t, n + 1, &block)
      end
    end

    # Withdrawn at t, given back a period later, and again.
    def flap(t)
      at(t) do
        @router.withdraw(@prefix) if @router.route(@prefix)&.usable?
        at(t + @period) do
          @router.originate(@prefix, metric: @metric)
          flap(t + 2 * @period)
        end
      end
    end
  end
end
