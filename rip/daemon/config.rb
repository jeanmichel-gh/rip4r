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

require 'yaml'
require 'rip/router'

module RIP
  module Daemon
    # rip4rd's file, read and checked. Unknown keys are refused by name,
    # as bfdd4r, ldp4rd and bgp4rd refuse them, so a typo is an error and
    # not a default (routescope docs/design/protocol-conventions.md, part
    # 6; docs/design/rip.md, "The daemon"):
    #
    #   socket: "@rip4rd"            # @ is the abstract namespace, the default
    #   interfaces:
    #     eth1:
    #       address: 10.0.12.1/24    # the router's own, with its length
    #       cost: 1                  # 1 to 15
    #       send: rip2               # rip2, rip1, compat or none (passive)
    #       receive: both            # rip1, rip2, both or none
    #       split_horizon: poisoned_reverse   # none, simple or poisoned_reverse
    #       password: secret         # simple password authentication
    #       keys:                    # or keyed digests (RFC 4822), by Key ID
    #         1:
    #           algorithm: md5       # md5, sha1, sha256, sha384 or sha512
    #           key: secret          # md5: 16 octets at most
    #           send_until: "2026-12-31T00:00:00Z"    # lifetimes, each
    #         2:                     # optional: send_from, send_until,
    #           algorithm: sha256    # accept_from, accept_until
    #           key: newer
    #           send_from: "2026-12-30T00:00:00Z"
    #   timers:                      # seconds: RFC 2453 3.8's by default
    #     update: 30
    #     timeout: 180
    #     garbage: 120
    #   halfway: true                # the heuristic of 3.9.2
    #   policy: rfc                  # rfc, lenient or strict
    #   redistribute:                # static routes RIP sends
    #     - prefix: 10.9.0.0/16
    #       metric: 2
    #       tag: 7
    #   kernel:                      # learned routes in the kernel, as ospfd's
    #     install: true
    #     metric: 120                # FRR's RIP distance
    #     protocol: 189              # rip in iproute2; another daemon's is refused
    #     table: 254                 # main
    class Config
      class Error < StandardError; end

      TOP = %w[socket interfaces timers halfway policy redistribute kernel].freeze
      INTERFACE = %w[address cost send receive split_horizon password keys].freeze
      TIMERS = %w[update timeout garbage].freeze
      ROUTE = %w[prefix metric tag].freeze
      KERNEL = { install: true, metric: 120, protocol: 189, table: 254 }.freeze
      # Route protocol numbers that are not ours to take: the kernel's
      # own, and those iproute2 (/usr/share/iproute2/rt_protos), FRR
      # (/etc/iproute2/rt_protos.d/frr.conf) and our other daemons name
      # (rip.md: rip4rd "refuses a protocol number another daemon uses").
      TAKEN = {
        0 => 'unspec', 1 => 'redirect', 2 => 'kernel', 3 => 'boot', 4 => 'static', 8 => 'gated', 9 => 'ra',
        10 => 'mrt', 11 => 'zebra', 12 => 'bird', 13 => 'dnrouted', 14 => 'xorp', 15 => 'ntk', 16 => 'dhcp',
        18 => 'keepalived', 42 => 'babel', 84 => 'ovn', 89 => 'ospfd', 99 => 'openr',
        186 => 'bgp: bgp4rd, FRR', 187 => 'isis: isisd, FRR', 188 => 'ospf: FRR', 190 => 'ripng', 191 => 'nhrp',
        192 => 'eigrp', 193 => 'ldp: ldp4rd, FRR', 194 => 'sharp', 195 => 'pbr', 196 => 'static: FRR',
        197 => 'openfabric', 198 => 'srte'
      }.freeze
      DEFAULT_SOCKET = '@rip4rd'
      # What show.configuration gives for a secret: rip4rd masks its
      # secrets itself, so none leaves its read API (rip.md).
      MASK = 'redacted'

      attr_reader :socket, :interfaces, :timers, :halfway, :policy, :redistribute, :kernel

      def self.load(path)
        new(YAML.safe_load(File.read(path), filename: path, permitted_classes: [Time]) || {})
      rescue Psych::SyntaxError, SystemCallError => e
        raise Error, e.message
      end

      # "@name" is the abstract socket "\0name"; anything else a path.
      def self.socket_path(name)
        name.start_with?('@') ? "\0#{name[1..]}" : name
      end

      def initialize(hash = {})
        raise Error, 'the file is not a YAML mapping' unless hash.is_a?(Hash)

        h = hash.transform_keys(&:to_s)
        refuse(h.keys - TOP, 'key')
        @socket = (h['socket'] || DEFAULT_SOCKET).to_s
        @interfaces = interfaces_of(h['interfaces'] || {})
        @timers = timers_of(h['timers'] || {})
        @halfway = boolean('halfway', h.fetch('halfway', true))
        @policy = choice('policy', h.fetch('policy', 'rfc'), Validation::POLICIES)
        @redistribute = Array(h['redistribute']).map { route(_1) }
        @kernel = kernel_of(h['kernel'] || {})
      end

      # What Router.new takes, but the scheduler.
      def router_options
        { timers: @timers, halfway: @halfway, policy: @policy }
      end

      def to_hash
        { socket: @socket, interfaces: @interfaces, timers: @timers, halfway: @halfway, policy: @policy,
          redistribute: @redistribute, kernel: @kernel }
      end

      # The file as read, with String keys and the defaults rip4rd took:
      # what config.* edits. Config.new(tree) is this Config again.
      def tree
        t = { 'socket' => @socket }
        t['interfaces'] = @interfaces.to_h do |n, o|
          [n, o.to_h { |k, v| [k.to_s, k == :keys ? key_tree(v) : (v.is_a?(Symbol) ? v.to_s : v)] }]
        end
        t['timers'] = @timers.to_h { [_1.to_s, _2] }
        t['halfway'] = @halfway
        t['policy'] = @policy.to_s
        t['redistribute'] = @redistribute.map { |r| r.to_h { [_1.to_s, _2] } }
        t['kernel'] = @kernel.to_h { [_1.to_s, _2] }
        t
      end

      # show.configuration: the file, each password and key masked.
      def shown
        to_hash.merge(interfaces: @interfaces.transform_values do |o|
          o = o.merge(password: MASK) if o.key?(:password)
          o = o.merge(keys: key_tree(o[:keys]).transform_values { _1.merge('key' => MASK) }) if o.key?(:keys)
          o
        end)
      end

      # An interface's keys as the file has them.
      def key_tree(keys) = KeyChain.tree(keys)

      private

      def interfaces_of(h)
        raise Error, 'interfaces is a mapping of names' unless h.is_a?(Hash)

        h.to_h do |name, i|
          raise Error, "interface #{name}: not a mapping" unless i.is_a?(Hash)

          i = i.transform_keys(&:to_s)
          refuse(i.keys - INTERFACE, "key of interface #{name}")
          o = { address: i['address']&.to_s || raise(Error, "interface #{name} needs an address") }
          o[:cost] = whole("interface #{name} cost", i['cost']) if i.key?('cost')
          %w[send receive split_horizon].each { |k| o[k.to_sym] = i[k].to_s.to_sym if i.key?(k) }
          o[:password] = i['password'].to_s if i.key?('password')
          o[:keys] = keys_of(name, i['keys']) if i.key?('keys')
          begin
            Router::Interface.new(name.to_s, **o)
          rescue ArgumentError => e
            raise Error, "interface #{name}: #{e.message}"
          end
          [name.to_s, o]
        end
      end

      # The keys of an interface, by Key ID: what Router::Interface takes.
      def keys_of(name, h)
        KeyChain.options(h)
      rescue ArgumentError => e
        raise Error, "interface #{name} #{e.message}"
      end

      def timers_of(h)
        raise Error, 'timers is a mapping' unless h.is_a?(Hash)

        h = h.transform_keys(&:to_s)
        refuse(h.keys - TIMERS, 'timer')
        h.to_h do |k, v|
          n = Float(v)
          raise ArgumentError unless n.positive?

          [k.to_sym, n]
        rescue ArgumentError, TypeError
          raise Error, "timer #{k} #{v.inspect} is not a positive number of seconds"
        end
      end

      def kernel_of(h)
        raise Error, 'kernel is a mapping' unless h.is_a?(Hash)

        h = h.transform_keys(&:to_s)
        refuse(h.keys - KERNEL.keys.map(&:to_s), 'key of kernel')
        k = KERNEL.dup
        k[:install] = boolean('kernel install', h['install']) if h.key?('install')
        %w[metric protocol table].each { k[_1.to_sym] = whole("kernel #{_1}", h[_1]) if h.key?(_1) }
        raise Error, "kernel metric #{k[:metric]} is not 0 to 4294967295" unless k[:metric].between?(0, 0xffff_ffff)
        raise Error, "kernel table #{k[:table]} is not 1 to 4294967295" unless k[:table].between?(1, 0xffff_ffff)
        unless k[:protocol].between?(0, 255) && !TAKEN.key?(k[:protocol])
          why = TAKEN[k[:protocol]] ? "taken (#{TAKEN[k[:protocol]]})" : 'not 0 to 255'
          raise Error, "kernel protocol #{k[:protocol]} is #{why}"
        end
        k
      end

      def route(r)
        raise Error, "a redistribute entry is not a mapping: #{r.inspect}" unless r.is_a?(Hash)

        r = r.transform_keys(&:to_s)
        refuse(r.keys - ROUTE, 'key of a redistributed route')
        o = { prefix: r['prefix']&.to_s || raise(Error, 'a redistributed route needs a prefix'),
              metric: r.key?('metric') ? whole("#{r['prefix']} metric", r['metric']) : 1 }
        o[:tag] = whole("#{r['prefix']} tag", r['tag']) if r.key?('tag')
        raise Error, "#{o[:prefix]} metric #{o[:metric]} is not 1 to 15" unless o[:metric].between?(1, 15)

        begin
          IPAddr.new(o[:prefix])
        rescue IPAddr::Error
          raise Error, "#{o[:prefix].inspect} is not a prefix"
        end
        o
      end

      def whole(what, v)
        Integer(v)
      rescue ArgumentError, TypeError
        raise Error, "#{what} #{v.inspect} is not a whole number"
      end

      def boolean(what, v)
        raise Error, "#{what} #{v.inspect} is true or false" unless [true, false].include?(v)

        v
      end

      def choice(what, v, allowed)
        s = v.to_s.to_sym
        raise Error, "#{what} #{v.inspect} is one of #{allowed.join(', ')}" unless allowed.include?(s)

        s
      end

      def refuse(keys, what)
        raise Error, "unknown #{what} #{keys.join(', ')}" unless keys.empty?
      end
    end
  end
end
