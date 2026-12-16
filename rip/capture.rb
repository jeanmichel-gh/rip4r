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

require 'json'
require 'optparse'
require 'time'
require 'rip/capture/field'
require 'rip/capture/pcap'
require 'rip/capture/frame'

module RIP
  # rip4r capture: RIP and RIPng packets captured next to a router,
  # dissected, one JSON line each, as bfd4r-capture prints BFD's
  # (routescope docs/design/rip.md, docs/design/capture-several.md):
  #
  #   {"capture": {"interface":, "file":, "link":, "filter":, "unit": "frame"}}   first
  #   {"packet": {"seq":, "time":, "length":, "hex":, "summary":, "fields":, "errors":}}
  #   {"error": "..."}                                            and the exit status is 1
  #
  # The capture line comes once tcpdump's pcap header is read, so once
  # tcpdump has the interface open (capture-several.md, contract 2).
  # routescope runs it in a container that shares the router's network
  # namespace: docker run --network container:NODE IMAGE capture -i eth1.
  #
  # Not loaded by rip4r.rb: the daemon has no use for it.
  module Capture
    PORTS = "udp port #{Message::PORT} or udp port #{Message::Ng::PORT}".freeze
    # On an interface: untagged, one VLAN tag, or QinQ's two, as bfd4r's:
    # `udp port` alone reads the EtherType at octet 12, so it drops a tag
    # written in the frame.
    FILTER = "#{PORTS} or (vlan and (#{PORTS} or (vlan and (#{PORTS}))))".freeze
    # On any, in Linux cooked v1, tcpdump refuses `vlan`: what is not IP
    # comes through, and the helper drops what is not RIP (bfd4r's,
    # measured there).
    FILTER_ANY = "#{PORTS} or not (ip or ip6)".freeze

    module_function

    # A first word "capture" is dropped: routescope runs every capture
    # image as IMAGE capture -i IFACE.
    def run(argv, out: $stdout)
      argv = argv.drop(1) if argv.first == 'capture'
      opts = { interface: 'eth0', filter: nil, count: nil, file: nil }
      OptionParser.new do |o|
        o.banner = 'usage: rip4r capture [-i IFACE] [-r FILE] [-f FILTER] [-c N]'
        o.on('-i', '--interface IFACE', 'where tcpdump captures, eth0 by default') { opts[:interface] = _1 }
        o.on('-r', '--read FILE', 'a pcap file, - for stdin, in place of tcpdump') { opts[:file] = _1 }
        o.on('-f', '--filter EXPR', "tcpdump's filter, RIP's ports by default, tagged too") { opts[:filter] = _1 }
        o.on('-c', '--count N', Integer, 'stop after N packets') { opts[:count] = _1 }
      end.parse!(argv)
      out.sync = true
      # On any with its own filter, only RIP is printed (FILTER_ANY).
      only = opts[:filter].nil? && opts[:interface] == 'any'
      opts[:filter] ||= opts[:interface] == 'any' ? FILTER_ANY : FILTER
      io, pid = source(opts)
      reader = Pcap.new(io)
      link = Frame::LINKS.fetch(reader.link) { raise ArgumentError, "link type #{reader.link} is not supported" }
      out.puts JSON.generate(capture: { interface: opts[:file] ? nil : opts[:interface], file: opts[:file],
                                        link: link, filter: opts[:filter], unit: 'frame' })
      seq = 0
      reader.each do |rec|
        frame = Frame.new(rec.data, link: link)
        next if only && !frame.rip?

        seq += 1
        out.puts JSON.generate(packet: { seq: seq, time: rec.time.utc.iso8601(6), length: rec.length,
                                         hex: rec.data.unpack1('H*') }.merge(frame.to_h))
        break if opts[:count] && seq >= opts[:count]
      end
      0
    rescue Pcap::Error, ArgumentError, OptionParser::ParseError, SystemCallError => e
      out.puts JSON.generate(error: e.message)
      1
    ensure
      if pid
        begin
          Process.kill('TERM', pid)
          Process.wait(pid)
        rescue SystemCallError
          nil
        end
      end
    end

    # tcpdump's command. On any, Linux cooked v1 (link type 113): tcpdump
    # 4.99 writes v2, 276, unless asked.
    def tcpdump(opts)
      link = opts[:interface] == 'any' ? %w[-y LINUX_SLL] : []
      ['tcpdump', '-U', '-n', '-s', '0', *link, '-w', '-', '-i', opts[:interface], *opts[:filter].split]
    end

    # The pcap stream: a file, stdin, or tcpdump on the interface.
    def source(opts)
      return [$stdin.binmode, nil] if opts[:file] == '-'
      return [File.open(opts[:file], 'rb'), nil] if opts[:file]

      r, w = IO.pipe
      pid = begin
        Process.spawn(*tcpdump(opts), out: w, err: File::NULL)
      rescue Errno::ENOENT
        # Only tcpdump's: a file not there is its own error, above.
        raise ArgumentError, 'tcpdump is not installed here'
      end
      w.close
      [r, pid]
    end
  end
end
