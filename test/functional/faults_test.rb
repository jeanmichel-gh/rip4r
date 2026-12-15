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
require 'rip4r'

# Each Fault sent to our Router, with the interface set up as the
# entry's context says: what our receiver does, against what the RFC
# expects (the fault matrix's required column, in one process; step 5
# sends them over the wire to rip4rd).
class Faults_Test < Test::Unit::TestCase
  include RIP

  # The entries our Router cannot be set up to meet yet, and why.
  NOT_REACHED = {
    source_not_link_local: 'RIPng is rip.md\'s step 9',
    hop_limit_not_255: 'RIPng is rip.md\'s step 9',
    bad_prefix_length: 'RIPng is rip.md\'s step 9',
    next_hop_not_link_local: 'RIPng is rip.md\'s step 9'
  }.freeze

  CONNECTED = '10.0.12.0/24'
  # The route of what the peer sent before an entry, when the entry
  # needs a history: seq_decreasing's last sequence number.
  BEFORE = '10.9.0.0/16'

  def router(entry, policy: :rfc)
    @s = Runtime::Scheduler.new(Runtime::ManualClock.new)
    r = Router.new(scheduler: @s, random: Random.new(1), policy: policy)
    ctx = entry[:context]
    options = {}
    options[:receive] = ctx[:receive] if ctx[:receive]
    options[:password] = ctx[:password] if ctx[:auth] == :password
    options[:keys] = [Fault::KEY] if ctx[:auth] == :crypto
    r.add_interface('e1', address: Fault::RECEIVER, **options)
    before(r, ctx)
    @findings = []
    r.on_event { |type, data| @findings << data[:finding].name if type == :finding }
    r
  end

  # What the entry's context says the receiver heard before: a message
  # signed with Fault::KEY at each last sequence number, so the peer has
  # a route in service.
  def before(r, ctx)
    (ctx[:last_sequence] || {}).each do |key_id, sequence|
      sa = SecurityAssociation.new(**Fault::KEY, key_id: key_id)
      m = Message.new(command: :response, entries: [{ prefix: BEFORE, metric: 1 }])
      r.receive(Message.new(sa.sign(m, sequence: sequence)), interface: 'e1', source: Fault::PEER)
    end
  end

  # Sends the entry to the router, as the wire gives it.
  def send_fault(r, name)
    ctx = Fault.context(name)
    r.receive(Message.new(Fault.wire(name)), interface: 'e1', source: ctx[:source], port: ctx[:port])
    @s.run_due
  end

  def learned(r)
    r.routes.reject(&:local?).to_h { [_1.prefix, _1.next_hop] }
  end

  def test_every_entry_is_reached_or_says_why_not
    assert_empty NOT_REACHED.keys - Fault.names
    assert_equal NOT_REACHED.keys.sort, Fault.catalog.select { _1[:ripng] }.map { _1[:name] }.sort
  end

  def test_each_entry_against_our_router
    Fault.catalog.each do |e|
      next if NOT_REACHED.key?(e[:name])

      r = router(e)
      send_fault(r, e[:name])
      assert_equal [e[:name]], @findings, e[:name]
      case e[:action]
      when :discard
        assert_equal({}, learned(r).except(BEFORE), e[:name])
        assert_equal 1, r.counters[:discarded], e[:name]
      when :ignore_entry
        assert_equal({ Fault::ROUTE => Fault::PEER }, learned(r), e[:name])
        assert_equal 1, r.counters[:entries_ignored], e[:name]
      when :use_sender, :accept
        assert_equal({ Fault::ROUTE => Fault::PEER }, learned(r), e[:name])
      when :record
        assert_equal 0, r.counters[:discarded], e[:name]
      else flunk "#{e[:name]}: action #{e[:action]}"
      end
    end
  end

  # The two :record entries, what our router does under each policy:
  # an unknown command changes nothing; 26 entries are all learned,
  # unless :strict discards the message (rip.md, RIP::Validation).
  def test_the_record_entries_under_each_policy
    e = Fault.entry(:unknown_command)
    Validation::POLICIES.each do |policy|
      r = router(e, policy: policy)
      send_fault(r, :unknown_command)
      assert_equal({}, learned(r), policy)
    end
    e = Fault.entry(:too_many_entries)
    { rfc: 26, lenient: 26, strict: 0 }.each do |policy, count|
      r = router(e, policy: policy)
      send_fault(r, :too_many_entries)
      assert_equal count, learned(r).size, policy
    end
  end

  # A refused message is still counted as received, and a later correct
  # one from the same peer is learned: nothing is held against it.
  def test_a_discarded_message_leaves_the_peer_heard_again
    r = router(Fault.entry(:version_zero))
    send_fault(r, :version_zero)
    r.receive(Message.new(Fault.v2.encode), interface: 'e1', source: Fault::PEER)
    @s.run_due
    assert_equal({ Fault::ROUTE => Fault::PEER }, learned(r))
    assert_equal [2, 1], r.counters.values_at(:received, :discarded)
  end
end
