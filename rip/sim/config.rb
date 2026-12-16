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
require 'ipaddr'

module RIP
  module Sim
    # rip4r-sim's file:
    #
    #   interface: eth1          the interface it sends on, required
    #   address: 10.0.12.2/24    its address there, with its length, required
    #   api: 127.0.0.1:8080      its HTTP API (the loopback by default)
    #
    # An injector keeps no neighbor from a file, so rip4rd's keys are
    # refused by name, as bfd4r-sim refuses bfdd4r's: its neighbor comes
    # from POST /api/neighbor.
    class Config
      class Error < StandardError; end

      KEYS = %w[interface address api].freeze
      DAEMON_KEYS = %w[interfaces redistribute socket timers halfway policy kernel].freeze

      attr_reader :interface, :address, :length, :api

      def self.load(path)
        new(YAML.safe_load(File.read(path), filename: path) || {})
      rescue Psych::SyntaxError, SystemCallError => e
        raise Error, e.message
      end

      def initialize(hash)
        raise Error, 'the file is not a YAML mapping' unless hash.is_a?(Hash)

        h = hash.transform_keys(&:to_s)
        daemon = h.keys & DAEMON_KEYS
        unless daemon.empty?
          raise Error, "#{daemon.join(', ')}: that is rip4rd's file; rip4r-sim's neighbor comes from POST /api/neighbor"
        end

        unknown = h.keys - KEYS
        raise Error, "unknown key #{unknown.join(', ')}; rip4r-sim's file takes #{KEYS.join(', ')}" unless unknown.empty?

        @interface = h['interface']&.to_s or raise Error, 'interface: the interface to send on is required'
        text = h['address'] or raise Error, 'address: its address on the interface, as 10.0.12.2/24, is required'
        @address, len = text.to_s.split('/')
        raise Error, "address: #{text.inspect} needs its length, as 10.0.12.2/24" unless len&.match?(/\A\d+\z/)

        @length = Integer(len)
        IPAddr.new(@address)
        raise Error, "address: #{text.inspect} is not IPv4" unless IPAddr.new(@address).ipv4?
        raise Error, "address: length #{@length} is not 0 to 32" unless @length.between?(0, 32)

        @api = (h['api'] || '127.0.0.1:8080').to_s
      rescue IPAddr::Error
        raise Error, "address: #{h['address'].inspect} is not an address"
      end

      def cidr = "#{@address}/#{@length}"
    end
  end
end
