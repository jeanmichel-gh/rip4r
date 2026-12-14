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

require 'rip/runtime/clock'
require 'rip/runtime/scheduler'

module RIP
  module Runtime
    # One thread that owns a scheduler and what runs on it, as
    # Daemon::Runner is for rip4rd's Core and bfd4r's Runtime::Loop is for
    # bfd4r-sim: socket threads push packets, the API pushes calls, and
    # the thread waits on its queue until the next timer is due. rip4r-sim
    # runs its Injector on one.
    #
    #   loop = Loop.new { |octets, **meta| injector.receive(octets, **meta) }
    #   injector = Injector.new(scheduler: loop.scheduler, ...)
    #   loop.start
    #   loop.on_loop { injector.status }
    class Loop
      attr_reader :scheduler

      # on_packet: what a pushed packet is given to, on the loop.
      # logger: ->(level, message), told of what a packet raised.
      def initialize(clock: MonotonicClock.new, logger: nil, &on_packet)
        @scheduler = Scheduler.new(clock)
        @on_packet = on_packet
        @logger = logger
        @queue = Thread::Queue.new
        @thread = nil
      end

      def start
        @thread = Thread.new { run }
        self
      end

      def stop
        @queue.push([:stop])
        @thread&.join(2) || @thread&.kill
        @thread = nil
        self
      end

      def running?
        @thread&.alive? || false
      end

      def push_packet(octets, **meta)
        @queue.push([:packet, octets, meta])
      end

      # Runs the block on the loop and answers its value, or raises what
      # it raised. Inline when the loop is this thread or not started.
      def on_loop(&block)
        return block.call if @thread.nil? || Thread.current == @thread

        reply = Thread::Queue.new
        @queue.push([:call, block, reply])
        ok, value = reply.pop
        ok ? value : raise(value)
      end

      private

      def run
        loop do
          due = @scheduler.next_due
          wait = due ? [due - @scheduler.now, 0].max : 1.0
          job = @queue.pop(timeout: wait)
          while job
            return if job[0] == :stop

            work(job)
            job = @queue.empty? ? nil : @queue.pop
          end
          @scheduler.run_due
        end
      end

      def work(job)
        case job[0]
        when :packet
          begin
            @on_packet&.call(job[1], **job[2])
          rescue StandardError => e
            # One packet must not stop the loop.
            @logger&.call(:error, "packet: #{e.class}: #{e.message}")
          end
        when :call
          _, block, reply = job
          begin
            reply.push([true, block.call])
          rescue StandardError => e
            reply.push([false, e])
          end
        end
      end
    end
  end
end
