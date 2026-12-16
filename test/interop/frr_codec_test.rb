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

require 'test/unit'
require_relative '../../rip4r'
require_relative '../support/frr_rip'

# The codec's wire check against FRR's ripd, both ways (routescope
# protocol-conventions.md, amendment 1, stage 1): what FRR sends, the
# codec reads and writes back byte for byte, and Validation finds nothing
# in; what the codec builds, FRR learns, withdraws and answers.
#
# Root and FRR: see test/support/frr_rip.rb.
class FrrCodec_Test < Test::Unit::TestCase
  class << self
    attr_accessor :lab

    def shutdown
      lab&.stop
    end
  end

  def setup
    FrrRip.need(self)
    self.class.lab ||= FrrRip.new.start
    @lab = self.class.lab
    @lab.received
  end

  def response(version, entries)
    RIP::Message.new(command: :response, version: version, entries: entries).encode
  end

  def frr_route(prefix)
    @lab.wait_for { @lab.route(prefix) } or flunk("FRR has no RIP route to #{prefix}\n#{@lab.vtysh('show ip rip')}")
  end

  def frr_messages(timeout: 15)
    got = []
    @lab.wait_for(timeout) do
      got.concat(@lab.received.select { _1[:from] == FrrRip::THEIRS })
      yield(got)
    end
    got
  end

  # A request for the whole table, from us; FRR's answer and its regular
  # updates, read by the codec.
  def test_frr_sends_what_the_codec_reads
    @lab.send(RIP::Message.new(command: :request, entries: [{ afi: 0, metric: 16 }]).encode)
    got = frr_messages { |g| g.size >= 2 }
    assert_operator got.size, :>=, 2, 'an answer and a regular update'
    got.each do |p|
      m = RIP::Message.new(p[:octets])
      assert_equal p[:octets], m.encode
      assert_equal [:response, 2, 520], [m.command, m.version, p[:port]]
      findings = RIP::Validation.check(m, port: p[:port], source: p[:from], connected: ['10.0.12.0/24'],
                                          own: [FrrRip::OURS])
      assert_empty findings.map(&:to_s)
      assert_equal 1, m.entries.find { _1.prefix == FrrRip::FRR_NETWORK }&.metric, m.entries.map(&:to_s).inspect
    end
  end

  # RIP-2 with a tag and a Next Hop (RFC 2453 4.4): FRR adds its cost and
  # forwards to the Next Hop.
  def test_frr_learns_rip2_from_the_codec
    @lab.send(response(2, [{ prefix: '192.0.2.0/24', metric: 1, tag: 7 },
                           { prefix: '203.0.113.0/24', metric: 2, next_hop: '10.0.12.5' }]))
    a = frr_route('192.0.2.0/24')
    b = frr_route('203.0.113.0/24')
    assert_equal [2, FrrRip::OURS], [a['metric'], a['nexthops'][0]['ip']]
    assert_equal [3, '10.0.12.5'], [b['metric'], b['nexthops'][0]['ip']]
    assert_match(%r{192\.0\.2\.0/24 +#{Regexp.escape(FrrRip::OURS)} +2 +#{Regexp.escape(FrrRip::OURS)} +7}, @lab.vtysh('show ip rip'))
  end

  # RIP-1 has no mask; FRR gives 172.16.0.0 its natural one (3.7).
  def test_frr_learns_rip1_from_the_codec
    @lab.send(response(1, [{ address: '172.16.0.0', metric: 1 }]))
    assert_equal 2, frr_route('172.16.0.0/16')['metric']
  end

  # Metric 16 from the router a route came from withdraws it (3.8).
  def test_frr_withdraws_on_the_codecs_metric_16
    @lab.send(response(2, [{ prefix: '192.0.2.128/25', metric: 1 }]))
    frr_route('192.0.2.128/25')
    @lab.send(response(2, [{ prefix: '192.0.2.128/25', metric: 16 }]))
    assert @lab.wait_for { @lab.route('192.0.2.128/25').nil? }, @lab.vtysh('show ip rip')
  end

  # A request for two entries, one FRR has and one it has not (3.9.1).
  def test_frr_answers_the_codecs_request_for_entries
    @lab.send(RIP::Message.new(command: :request, entries: [{ prefix: FrrRip::FRR_NETWORK, metric: 16 },
                                                             { prefix: '10.99.0.0/16', metric: 16 }]).encode,
              to: FrrRip::THEIRS)
    answers = frr_messages(timeout: 10) { |g| g.any? { RIP::Message.new(_1[:octets]).entries.size == 2 } }
    m = answers.map { RIP::Message.new(_1[:octets]) }.find { _1.entries.size == 2 }
    refute_nil m, answers.map { RIP::Message.new(_1[:octets]).entries.map(&:to_s) }.inspect
    assert_equal [[FrrRip::FRR_NETWORK, 1], ['10.99.0.0/16', 16]], m.entries.map { [_1.prefix, _1.metric] }
  end
end
