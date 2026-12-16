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
require 'rip/daemon/config'
require 'rip/daemon/runner'
require 'rip/daemon/udp'
require 'rip/daemon/api'
require 'rip/daemon/link_watch'
require 'rip/kernel/netlink'

module RIP
  module Daemon
    # The rip4rd program, as bfd4r's bfdd4r: binds its API socket first,
    # so a second rip4rd in the namespace stops before touching anything;
    # then the UDP sockets, the Runner with the file's Router, and the
    # API; and runs until INT or TERM.
    class Server
      USAGE = <<~TEXT
        Usage: rip4rd [-f FILE] [-s NAME] [-p PORT] [--log FILE] [-d] [-v] [-h]

          -f, --file FILE     interfaces, timers and routes (rip/daemon/config.rb)
          -s, --socket NAME   the API socket (default: the file's, else $RIP4R_SOCKET,
                              else @rip4rd; @ is the abstract namespace)
          -p, --port PORT     the UDP port, 520 by default; another lets a test run
                              without root
              --log FILE      where to log; - is standard output, the default
          -d, --debug         log at debug
          -v, --version       the version
          -h, --help          this help

        One rip4rd per network namespace: a second one finds the socket in
        use and exits at once, with status 0.
      TEXT

      def initialize(out = $stdout, err = $stderr)
        @out = out
        @err = err
      end

      # Runs until a signal, or until stop is pushed on the queue a test
      # gives; answers the exit status.
      def start(argv, env = ENV, stop: nil)
        opts = parse(argv)
        return usage(0) if opts[:help]
        if opts[:version]
          @out.puts RIP::VERSION
          return 0
        end
        return usage(1) if opts[:error]

        # The traps first: the API answers before the loop runs, and a
        # TERM then must still stop rip4rd by its ensure.
        signals = trap_signals unless stop
        config = opts[:file] ? Config.load(opts[:file]) : Config.new
        name = opts[:socket] || (opts[:file] && config.socket) || env['RIP4R_SOCKET']
        path = Config.socket_path(name.nil? || name.empty? ? Config::DEFAULT_SOCKET : name)
        port = opts[:port] ? Integer(opts[:port]) : Udp::PORT
        logger = Logging.to_io(opts[:log] || '-', level: opts[:debug] ? :debug : :info)
        api = Api.new(nil, path: path, logger: logger)
        begin
          api.start
        rescue Api::InUse => e
          @err.puts "rip4rd: #{e.message}; this one exits"
          return 0
        end
        udp = Udp.new(port: port, logger: logger)
        kernel = Kernel::Netlink.new(protocol: config.kernel[:protocol], table: config.kernel[:table]) if config.kernel[:install]
        runner = Runner.new(transport: udp, config: config, logger: logger, kernel: kernel)
        udp.on_packet = ->(octets, **k) { runner.push_packet(octets, **k) }
        api.runner = runner
        logs = log_events(runner.core.events, logger)
        runner.start
        runner.on_loop(&:start)
        links = LinkWatch.new { runner.push_links }.start
        logger.call(:info, "rip4rd #{RIP::VERSION} answers on #{api.shown_path}, UDP port #{port}, " \
                           "#{config.interfaces.size} interface(s) from the file")
        stop ? stop.pop : signals.read(1)
        logger.call(:info, 'rip4rd stopping')
        runner.on_loop(&:stop)
        0
      rescue Config::Error, SystemCallError, ArgumentError => e
        @err.puts "rip4rd: #{e.message}"
        1
      ensure
        logs&.kill
        links&.stop
        api&.stop
        runner&.stop
        udp&.close
        kernel&.close
      end

      private

      # Every event, as a log line, from a thread of its own; the backlog
      # first, so what happened before the thread ran is logged too.
      def log_events(events, logger)
        sub = events.subscribe(since: 0)
        Thread.new do
          loop do
            sub.take(1.0).each { |e| logger.call(e.level, "#{e.kind}: #{e.message}") }
          end
        end
      end

      # INT and TERM write to a pipe; its reading end is answered.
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
          when '-s', '--socket' then opts[:socket] = value(argv, i += 1, opts)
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
