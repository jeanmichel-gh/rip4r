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
    # Keeps the kernel's RIP routes in line with the Router's, as ospfd's
    # Fib::Manager does (ospfv2 lib/ospfv2/fib/manager.rb). Runs on the
    # Runner's thread, from the Router's route events.
    #
    # - **What goes in**: a learned route in service, metric 1 to 15,
    #   with its next hop and interface, at the kernel metric 120 (FRR's
    #   RIP distance). A connected or redistributed route stays out: it is
    #   the kernel's or the administrator's already.
    # - **Only ours is touched.** A route new to us is an exclusive add,
    #   refused when another protocol has the prefix at our metric; only a
    #   route we put there is replaced; a delete names protocol 189. A
    #   refused add is tried again every RETRY seconds, and said once.
    # - **After a restart**, routes of ours already in the kernel are kept
    #   for hold seconds, the Router's timeout: by then every neighbor has
    #   sent its table, so the routes still wanted are wanted again, and
    #   the rest are deleted.
    # - **On stop**, every route of ours is deleted, as FRR's ripd's go.
    #
    #   writer = Kernel::Writer.new(backend: Kernel::Netlink.new, scheduler: s, hold: 180)
    #   writer.start
    #   router.on_event { |type, data| writer.event(type, data) }
    class Writer
      METRIC = 120
      RETRY = 5.0

      # say: ->(level, message, data) for what the kernel refused.
      def initialize(backend:, scheduler:, metric: METRIC, hold: 180.0, say: ->(*) {})
        @backend = backend
        @scheduler = scheduler
        @metric = metric
        @hold = hold
        @say = say
        @want = {}      # prefix => Route
        @installed = {} # prefix => Route, what we believe the kernel holds of ours
        @failed = {}    # prefix => message
        @leftovers = {}
        @retry = nil
      end

      def start
        @backend.dump.each do |r|
          @installed[r.prefix] = r
          @leftovers[r.prefix] = true
        end
        return if @leftovers.empty?

        @say.call(:info, "#{@leftovers.size} route(s) of ours in the kernel from before, kept #{@hold} s",
                  { leftovers: @leftovers.size })
        @scheduler.after(@hold) { end_hold }
      end

      # A Router event.
      def event(type, data)
        case type
        when :add, :change
          if data[:kind] == :rip && data[:metric] < 16 && data[:next_hop] && data[:interface]
            want(Route.new(prefix: data[:prefix], gateway: data[:next_hop], interface: data[:interface], metric: @metric))
          else
            unwant(data[:prefix])
          end
        when :down
          unwant(data[:prefix])
        end
      end

      # A route's state, for show.routes: :installed, the refusal, or nil
      # when it is not wanted in the kernel.
      def state(prefix)
        return nil unless @want.key?(prefix)

        @failed[prefix] || (@want[prefix].same?(@installed[prefix]) ? :installed : nil)
      end

      def to_hash
        { metric: @metric, protocol: @backend.protocol, installed: @installed.size, refused: @failed.dup,
          holding: !@leftovers.empty? }
      end

      # Links changed: the backend reads the interfaces again, since a
      # link made again has another index, and what was refused is tried
      # at once.
      def links_changed
        @backend.links_changed if @backend.respond_to?(:links_changed)
        @failed.keys.each { sync(_1) }
      end

      # rip4rd stops: every route of ours leaves the kernel.
      def stop
        @installed.values.each { |r| write(:delete, r) }
        @retry&.cancel
      end

      private

      def want(route)
        @want[route.prefix] = route
        sync(route.prefix)
      end

      def unwant(prefix)
        @want.delete(prefix)
        sync(prefix)
        @failed.delete(prefix) unless @installed.key?(prefix)
      end

      def sync(prefix)
        want = @want[prefix]
        have = @installed[prefix]
        if want
          @leftovers.delete(prefix)
          return if want.same?(have)

          write(have ? :replace : :add, want)
        elsif have && !@leftovers[prefix]
          write(:delete, have)
        end
      end

      def write(op, route)
        @backend.public_send(op, route)
        if op == :delete
          @installed.delete(route.prefix)
        else
          @installed[route.prefix] = route
        end
        @say.call(:info, "kernel took the #{op} of #{route}", { prefix: route.prefix, op: op }) if @failed.delete(route.prefix)
      rescue Error => e
        failed(op, route, e)
      end

      # A refused add or replace, or a delete that did not happen, is
      # tried again every RETRY seconds, and said once.
      def failed(op, route, error)
        unless @failed[route.prefix] == error.message
          @say.call(:warn, "kernel refused to #{op} #{route}: #{error.message}; tried again every #{RETRY} s",
                    { prefix: route.prefix, op: op, error: error.message })
        end
        @failed[route.prefix] = error.message
        try_again
      end

      def try_again
        return if @retry

        @retry = @scheduler.after(RETRY) do
          @retry = nil
          @failed.keys.each { sync(_1) }
          try_again unless @failed.empty?
        end
      end

      def end_hold
        gone = @leftovers.keys
        @leftovers.clear
        gone.each { |p| sync(p) }
        @say.call(:info, "hold over: #{gone.count { !@installed.key?(_1) }} route(s) from before deleted", {})
      end
    end
  end
end
