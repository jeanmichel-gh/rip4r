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

require 'rip/version'
require 'rip/logging'
require 'rip/runtime/loop'
require 'rip/sim/config'
require 'rip/sim/wire'
require 'rip/sim/injector'
require 'rip/sim/http'

module RIP
  module Sim
    # The rip4r-sim program, as bfd4r-sim: reads its file, starts the
    # injector on its loop and the HTTP API, logs its events, and runs
    # until INT or TERM. Port 520 is bound only while a neighbor runs.
    class Server
      USAGE = <<~TEXT
        Usage: rip4r-sim -f FILE [--api HOST:PORT] [-p PORT] [--log FILE] [-d] [-v] [-h]

          -f, --file FILE     the configuration: interface, address, api
              --api ADDR      the HTTP API, HOST:PORT or PORT (default 127.0.0.1:8080)
          -p, --port PORT     the RIP port, 520 by default; another lets a test run
                              without root
              --log FILE      where to log; - is standard output, the default
          -d, --debug         log at debug
          -v, --version       the version
          -h, --help          this help
      TEXT

      def initialize(out = $stdout, err = $stderr)
        @out = out
        @err = err
      end

      # Runs until a signal, or until stop is pushed on the queue a test
      # gives; answers the exit status. on_start: called with the HTTP
      # API once it listens, for a test to learn its port.
      def start(argv, stop: nil, on_start: nil)
        opts = parse(argv)
        return usage(0) if opts[:help]
        if opts[:version]
          @out.puts RIP::VERSION
          return 0
        end
        return usage(1) if opts[:error] || opts[:file].nil?

        signals = trap_signals unless stop
        config = Config.load(opts[:file])
        addr = Http.address(opts[:api] || config.api)
        port = opts[:port] ? Integer(opts[:port]) : Message::PORT
        logger = Logging.to_io(opts[:log] || '-', level: opts[:debug] ? :debug : :info)
        wire = Wire.new(port: port, logger: logger)
        injector = nil
        runner = Runtime::Loop.new(logger: logger) { |octets, **meta| injector.receive(octets, **meta) }
        injector = Injector.new(wire: wire, scheduler: runner.scheduler, interface: config.interface,
                                address: config.cidr, port: port)
        wire.on_packet = ->(octets, **meta) { runner.push_packet(octets, **meta) }
        logs = log_events(injector.events, logger)
        runner.start
        http = Http.new(injector, bind: addr[:bind], port: addr[:port], logger: logger,
                                  on_loop: ->(&b) { runner.on_loop(&b) }).start
        logger.call(:info, "rip4r-sim #{RIP::VERSION} #{config.cidr} on #{config.interface}: " \
                           "API on http://#{addr[:bind]}:#{http.port}")
        on_start&.call(http)
        stop ? stop.pop : signals.read(1)
        logger.call(:info, 'rip4r-sim stopping')
        runner.on_loop { injector.act('stop', {}) }
        0
      rescue Config::Error, ArgumentError, SystemCallError => e
        @err.puts "rip4r-sim: #{e.message}"
        1
      ensure
        logs&.kill
        http&.stop
        runner&.stop
        wire&.close
      end

      private

      def log_events(events, logger)
        sub = events.subscribe(since: 0)
        Thread.new do
          loop do
            sub.take(1.0).each { |e| logger.call(e.level, "#{e.kind}: #{e.message}") }
          end
        end
      end

      def trap_signals
        r, w = IO.pipe
        %w[INT TERM].each do |sig|
          Signal.trap(sig) do
            w.write_nonblock('x')
          rescue IOError, SystemCallError
            nil
          end
        end
        r
      end

      def usage(status)
        (status.zero? ? @out : @err).print USAGE
        status
      end

      def parse(argv)
        opts = {}
        i = 0
        while i < argv.size
          case argv[i]
          when '-f', '--file' then opts[:file] = value(argv, i += 1, opts)
          when '--api' then opts[:api] = value(argv, i += 1, opts)
          when '-p', '--port' then opts[:port] = value(argv, i += 1, opts)
          when '--log' then opts[:log] = value(argv, i += 1, opts)
          when '-d', '--debug' then opts[:debug] = true
          when '-v', '--version' then opts[:version] = true
          when '-h', '--help' then opts[:help] = true
          else opts[:error] = true
          end
          i += 1
        end
        opts
      end

      def value(argv, i, opts)
        argv[i] || (opts[:error] = true) && nil
      end
    end
  end
end
