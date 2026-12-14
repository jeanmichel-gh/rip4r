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
require 'rip/daemon/core'

# config.* on a Core on a manual clock: the candidate edited, compared,
# checked, committed, discarded and rolled back, and what each commit
# does to the running Router.
class Candidate_Test < Test::Unit::TestCase
  include RIP

  class Wire
    attr_reader :sent, :released

    def initialize
      @sent = []
      @released = []
    end

    def deliver(octets, interface:, to:, port:) = @sent << [interface, to, port, RIP::Message.new(octets)]
    def release(name) = @released << name
  end

  FILE = {
    'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' },
                      'eth2' => { 'address' => '10.0.13.1/24', 'password' => 'secret' } },
    'redistribute' => [{ 'prefix' => '10.8.0.0/16', 'metric' => 2 }]
  }.freeze

  def setup
    @s = Runtime::Scheduler.new(Runtime::ManualClock.new)
    @wire = Wire.new
    @core = Daemon::Core.new(config: Daemon::Config.new(FILE), transport: @wire, scheduler: @s, random: Random.new(1))
    @core.start
    @c = @core.candidate
  end

  def load(*lines) = @c.load('lines' => lines)
  def commit(**p) = @c.commit(p.transform_keys(&:to_s))
  def route(prefix) = @core.routes.find { _1[:prefix] == prefix }
  def hear(prefix, iface: 'eth1', from: '10.0.12.2')
    auth = iface == 'eth2' ? { auth: { type: :password, password: 'secret' } } : {}
    @core.receive(Message.new(command: :response, entries: [{ prefix: prefix, metric: 1 }], **auth).encode,
                  interface: iface, source: from)
    @s.run_due
  end

  def test_show_configuration_running_or_candidate_as_a_mapping_or_set_lines
    load('set interfaces eth1 cost 3')
    assert_equal({ address: '10.0.12.1/24' }, @c.configuration({})[:interfaces]['eth1'])
    assert_equal 3, @c.configuration('candidate' => true)[:interfaces]['eth1'][:cost]
    set = @c.configuration('format' => 'set')
    assert_include set.lines, "set interfaces eth2 password redacted\n"
    assert_include set.lines, "set redistribute 10.8.0.0/16 metric 2\n"
    assert_include set.lines, "set kernel protocol 189\n"
    assert_not_include set, 'secret'
    assert_include @c.configuration('format' => 'set', 'candidate' => true).lines, "set interfaces eth1 cost 3\n"
  end

  def test_compare_changed_and_discard
    assert_false @c.changed?({})
    assert_equal({ errors: [] }, load('set interfaces eth1 cost 3', 'delete redistribute 10.8.0.0/16'))
    assert @c.changed?({})
    assert_equal ['delete redistribute', 'set interfaces eth1 cost 3'], @c.compare({}), 'in the file\'s order'
    assert_equal({ discarded: true, changed: false }, @c.discard({}))
    assert_equal [], @c.compare({})
  end

  # A candidate is always a file rip4rd would read.
  def test_lines_rip4rd_would_refuse_leave_the_candidate
    load('set interfaces eth1 cost 3')
    assert_equal({ errors: ['interface eth1: cost 16 is not 1 to 15'] }, load('set interfaces eth1 cost 16'))
    assert_equal({ errors: ['unknown key colour'] }, load('set colour red'))
    assert_equal({ errors: ['line 1: nothing at interfaces eth9 to delete'] }, load('delete interfaces eth9'))
    assert_equal ['set interfaces eth1 cost 3'], @c.compare({})
  end

  # What the lines leave out is at its default, as in the file.
  def test_replace_is_the_whole_candidate
    assert_equal({ errors: [] }, @c.replace('lines' => ['set interfaces eth1 address 10.0.12.1/24']))
    assert_equal ['delete interfaces eth2', 'delete redistribute'], @c.compare({})
    @c.replace('lines' => ['set interfaces eth1 address 10.0.12.1/24', 'set interfaces eth2 address 10.0.13.1/24',
                           'set interfaces eth2 password secret', 'set redistribute 10.8.0.0/16 metric 2',
                           'set kernel metric 120', 'set halfway true'])
    assert_equal [], @c.compare({})
  end

  # A changed key of an interface: it goes down, its routes are deleted
  # and sent at 16, and it comes back with the key and asks again.
  def test_commit_takes_an_interface_down_and_up_for_its_keys
    hear('10.9.0.0/16')
    load('set interfaces eth1 cost 3')
    check = commit(check: true)
    assert_equal({ ok: true, errors: [], changes: ['set interfaces eth1 cost 3'],
                   warnings: ['eth1 goes down and up again for cost: the routes learned on it are deleted, ' \
                              'and its neighbors asked again'] }, check)
    assert_equal 1, route('10.0.12.0/24')[:metric], 'check changes nothing'
    sent = @wire.sent.size
    assert_equal check, commit(comment: 'cost')
    assert_equal 3, route('10.0.12.0/24')[:metric]
    assert_equal 16, route('10.9.0.0/16')[:metric], 'learned on eth1: deleted'
    assert_equal ['eth1'], @wire.released
    assert @wire.sent[sent..].any? { _1[0] == 'eth1' && _1[3].request? }, 'eth1 asks again'
    assert_equal [], @c.compare({})
    assert_equal 3, @c.configuration({})[:interfaces]['eth1'][:cost]
  end

  def test_commit_adds_and_takes_away_an_interface
    load('delete interfaces eth2', 'set interfaces eth3 address 10.0.14.1/24')
    r = commit
    assert_equal ['eth2 leaves RIP: the routes learned on it are deleted'], r[:warnings]
    assert_equal %w[eth1 eth3], @core.interfaces.map { _1[:name] }
    assert_equal 16, route('10.0.13.0/24')[:metric]
    assert_equal 1, route('10.0.14.0/24')[:metric]
  end

  def test_commit_sends_withdraws_and_changes_redistributed_routes
    load('set redistribute 10.8.0.0/16 metric 5', 'set redistribute 10.7.0.0/16 metric 1',
         'set redistribute 10.7.0.0/16 tag 9')
    assert commit[:ok]
    assert_equal [5, :static], route('10.8.0.0/16').values_at(:metric, :kind)
    assert_equal [1, 9], route('10.7.0.0/16').values_at(:metric, :tag)
    load('delete redistribute 10.8.0.0/16')
    assert commit[:ok]
    assert_equal 16, route('10.8.0.0/16')[:metric]
    @s.advance(5)
    entries = @wire.sent.last(2).flat_map { _1[3].entries.map(&:to_hash) }
    assert_include entries, { prefix: '10.8.0.0/16', metric: 16 }
  end

  # What the Router or the kernel writer reads once is refused, by name,
  # and nothing is done.
  def test_a_key_read_once_refuses_the_commit
    load('set timers update 10', 'set kernel metric 100', 'set interfaces eth1 cost 3')
    r = commit
    assert_false r[:ok]
    assert_equal ['kernel metric cannot change while rip4rd runs: the kernel writer is built once, when rip4rd ' \
                  'starts, and the routes it put in carry the old metric, protocol and table; change the file and ' \
                  'restart rip4rd',
                  'timers update cannot change while rip4rd runs: the Router reads them once, when it is built, ' \
                  "and every route's timers run on them; change the file and restart rip4rd"], r[:errors]
    assert_equal 1, route('10.0.12.0/24')[:metric]
    assert_equal 3, @c.compare({}).size, 'the candidate stays'
    assert_equal [], @c.history({})
  end

  # rip.md: a commit that keeps the mask keeps the secret.
  def test_the_mask_sent_back_keeps_the_password
    lines = @c.configuration('format' => 'set').lines.map(&:chomp)
    assert_equal({ errors: [] }, @c.replace('lines' => lines))
    assert_equal [], @c.compare({})
    load('set interfaces eth1 cost 2')
    assert commit[:ok]
    hear('10.6.0.0/16', iface: 'eth2', from: '10.0.13.2')
    assert_equal 2, route('10.6.0.0/16')[:metric], 'eth2 still takes the secret'
    assert_equal({ errors: ['interface eth1 password: redacted is the mask, and eth1 has no password to keep'] },
                 load('set interfaces eth1 password redacted'))
  end

  def test_a_changed_password_shows_masked
    load('set interfaces eth2 password other')
    assert_equal ['set interfaces eth2 password redacted'], @c.compare({})
    assert_equal ['eth2 goes down and up again for password: the routes learned on it are deleted, ' \
                  'and its neighbors asked again'], commit[:warnings]
    assert_equal 'other', @core.router.interfaces['eth2'].password
  end

  def test_history_and_rollback
    load('set interfaces eth1 cost 2')
    commit(comment: 'two')
    load('set interfaces eth1 cost 3')
    commit
    assert_equal [[nil, 1], ['two', 1]], @c.history({}).map { _1.values_at(:comment, :changes) }
    assert_match(/\A\d{4}-\d\d-\d\dT[\d:.]+Z\z/, @c.history({}).first[:time])
    assert_equal({ rollback: 2, changed: true }, @c.rollback('number' => 2))
    assert_equal ['delete interfaces eth1 cost'], @c.compare({})
    assert commit[:ok]
    assert_nil @c.configuration({})[:interfaces]['eth1'][:cost]
    assert_equal 1, route('10.0.12.0/24')[:metric]
    assert_equal({ rollback: 0, changed: false }, @c.rollback({}))
    e = assert_raise(ArgumentError) { @c.rollback('number' => 4) }
    assert_equal 'rollback 4 does not exist: this rip4rd has 0 to 3', e.message
  end

  def test_a_commit_with_nothing_to_do_does_nothing
    assert_equal({ ok: true, errors: [], warnings: [], changes: [] }, commit)
    assert_equal [], @c.history({})
  end

  def test_unknown_parameters_are_refused
    e = assert_raise(ArgumentError) { @c.commit('chek' => true) }
    assert_equal 'unknown parameter(s) chek: this takes check, comment', e.message
    e = assert_raise(ArgumentError) { @c.load('lines' => 'set halfway false') }
    assert_equal 'lines is a list of set and delete lines', e.message
    assert_raise(ArgumentError) { @c.configuration('format' => 'xml') }
  end
end
