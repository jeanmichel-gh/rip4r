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
require 'rip/fault'

class Fault_Test < Test::Unit::TestCase
  include RIP

  def findings(name)
    m = Fault.build(name)
    Validation.check(m.class.new(Fault.wire(name)), **Fault.context(name))
  end

  # The catalog and Validation agree: each entry makes one finding, the
  # one it is named for, read back from its octets.
  def test_each_entry_makes_its_one_finding
    Fault.catalog.each do |e|
      assert_equal [e[:name]], findings(e[:name]).map(&:name), e[:name]
    end
  end

  def test_every_finding_has_an_entry
    assert_equal Validation::RULES.keys.sort, Fault.names.sort
    assert_equal Fault.names.uniq, Fault.names
  end

  def test_expect_is_the_rules_action
    Fault.catalog.each do |e|
      assert_equal Validation::RULES.fetch(e[:name])[0], e[:action], e[:name]
      assert_equal e[:action], findings(e[:name]).first.action, e[:name]
    end
  end

  def test_each_entry_says_what_it_is
    Fault.catalog.each do |e|
      assert_match(/\ARFC \d+ \d/, e[:rfc], e[:name])
      refute_empty e[:description], e[:name]
      assert_equal e[:ripng], Fault.build(e[:name]).is_a?(Message::Ng), e[:name]
    end
  end

  # An entry that ignores one entry, or treats a next hop as the sender,
  # carries a correct route too, so a receiver is seen to keep it.
  def test_an_entry_level_fault_carries_a_correct_route
    Fault.catalog.select { %i[ignore_entry use_sender].include?(_1[:action]) }.each do |e|
      m = Fault.build(e[:name])
      route = e[:ripng] ? Fault::NG_ROUTE : Fault::ROUTE
      assert_include m.entries.map { _1.respond_to?(:prefix) ? _1.prefix : nil }, route, e[:name]
    end
  end

  def test_build_wire_and_context
    m = Fault.build(:bad_metric)
    assert_equal [17, 1], m.entries.map(&:metric)
    assert_equal m.encode, Fault.wire(:bad_metric)
    assert_equal({ port: 520, receive: :both, auth: nil, source: '10.0.12.2', connected: ['10.0.12.0/24'],
                   own: ['10.0.12.1'] }, Fault.context(:bad_metric))
    assert_equal '10.0.12.1', Fault.context(:source_is_own)[:source]
    assert_equal '10.0.40.9', Fault.context(:source_is_own, peer: '10.0.40.2', receiver: '10.0.40.9/24')[:source]
    assert_equal({ port: 521, hop_limit: 64, multicast: true, source: 'fe80::2', own: [] },
                 Fault.context(:hop_limit_not_255))
  end

  def test_an_unknown_name_is_refused
    assert_raise(ArgumentError) { Fault.entry(:nonsense) }
  end

  def test_the_crafting_helpers
    o = Fault.wire(:bad_metric)
    assert_equal o.byteslice(0, 5), Fault.truncate(o, 5)
    assert_equal o + "\x00\x00".b, Fault.pad(o, 2)
    assert_equal 9, Message.new(Fault.command(o, 9)).command
    assert_equal 0, Message.new(Fault.version(o, 0)).version
    assert_equal %w[10.3.0.0/16 10.3.0.0/16 10.1.0.0/16], Message.new(Fault.duplicate(o)).entries.map(&:prefix)
    assert_raise(ArgumentError) { Fault.command(o, 256) }
  end

  # duplicate builds the message again, so a keyed digest's Packet
  # Length is worked out, and raises past its 16 bits rather than wrap
  # (CLAUDE.md, Conventions).
  def test_duplicate_works_out_the_packet_length
    auth = Fault.crypto
    m = Message.new(command: :response, auth: auth, entries: [Fault.route] * 2)
    two = Message.new(Fault.duplicate(m.encode))
    assert_equal 4 + 20 * 4, two.encode.byteslice(8, 2).unpack1('n')
    big = Message.new(command: :response, auth: auth, entries: [Fault.route] * 3275).encode
    assert_match(/packet length 65544 does not fit/, assert_raise(ArgumentError) { Fault.duplicate(big) }.message)
  end
end
