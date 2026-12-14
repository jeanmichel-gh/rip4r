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
require 'rip/daemon/set_lines'
require 'rip/daemon/config'

# The file as set lines: rendered, read back, compared.
class SetLines_Test < Test::Unit::TestCase
  S = RIP::Daemon::SetLines

  FILE = {
    'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'cost' => 2, 'split_horizon' => 'simple' },
                      'eth2' => { 'address' => '10.0.13.1/24', 'password' => 'a secret' } },
    'timers' => { 'update' => 5, 'timeout' => 15 },
    'halfway' => false,
    'redistribute' => [{ 'prefix' => '10.9.0.0/16', 'metric' => 2, 'tag' => 7 }]
  }.freeze

  def test_lines_name_each_value_and_a_route_by_its_prefix
    assert_equal ['set interfaces eth1 address 10.0.12.1/24', 'set interfaces eth1 cost 2',
                  'set interfaces eth1 split_horizon simple', 'set interfaces eth2 address 10.0.13.1/24',
                  'set interfaces eth2 password "a secret"', 'set timers update 5', 'set timers timeout 15',
                  'set halfway false', 'set redistribute 10.9.0.0/16 metric 2', 'set redistribute 10.9.0.0/16 tag 7'],
                 S.to_set(FILE)
  end

  def test_the_lines_read_back_as_the_file
    assert_equal FILE, S.apply({}, S.to_set(FILE))
  end

  # A quoted word stays a word, whatever it looks like.
  def test_quotes_keep_a_word_a_word
    t = S.apply({}, ['set interfaces eth1 password "1234"', 'set interfaces eth1 cost 1234',
                     'set interfaces eth2 password "say \"hi\" \\\\ now"', 'set halfway "true"'])
    assert_equal ['1234', 1234], t['interfaces']['eth1'].values_at('password', 'cost')
    assert_equal 'say "hi" \\ now', t['interfaces']['eth2']['password']
    assert_equal 'true', t['halfway']
    assert_equal t, S.apply({}, S.to_set(t))
  end

  def test_a_whole_float_is_written_whole
    assert_equal ['set timers update 30', 'set timers garbage 1.5'],
                 S.to_set('timers' => { 'update' => 30.0, 'garbage' => 1.5 })
  end

  # compare's lines, loaded on the running file, give the candidate.
  def test_compare_loads_back
    after = S.apply(FILE, ['set interfaces eth1 cost 3', 'delete interfaces eth2', 'set interfaces eth3 address 10.0.14.1/24',
                           'delete redistribute 10.9.0.0/16 tag', 'set redistribute 10.8.0.0/16 metric 1'])
    lines = S.compare(FILE, after)
    assert_equal ['set interfaces eth1 cost 3', 'delete interfaces eth2', 'delete redistribute 10.9.0.0/16 tag',
                  'set interfaces eth3 address 10.0.14.1/24', 'set redistribute 10.8.0.0/16 metric 1'], lines
    assert_equal after, S.apply(FILE, lines)
    assert_equal [], S.compare(FILE, S.apply({}, S.to_set(FILE)))
  end

  def test_compare_masks_what_it_is_told
    after = S.apply(FILE, ['set interfaces eth2 password other'])
    assert_equal ['set interfaces eth2 password redacted'], S.compare(FILE, after, mask: { 'password' => 'redacted' })
  end

  # A delete that empties a block takes the block: an interface with no
  # keys is no interface.
  def test_a_block_left_empty_goes
    t = S.apply({ 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } } }, ['delete interfaces eth1 address'])
    assert_equal({}, t)
  end

  def test_what_cannot_be_read_is_refused_by_line
    { ['bogus interfaces'] => /line 1: "bogus" is not set or delete/,
      ['set halfway'] => /line 1: set needs a path and a value/,
      ['', 'delete'] => /line 2: delete needs a path/,
      ['delete interfaces eth9'] => /line 1: nothing at interfaces eth9 to delete/,
      ['set halfway false', 'set halfway x y'] => /line 2: halfway is a value, not a block/,
      ['set interfaces eth1 1'] => /line 1: interfaces eth1 is a block: set one of its keys/,
      ['set interfaces eth1 password "open'] => /line 1: a quote is not closed/ }.each do |lines, error|
      e = assert_raise(S::Error, lines.inspect) { S.apply(FILE, lines) }
      assert_match error, e.message
    end
  end

  def test_the_given_tree_is_left_alone
    before = Marshal.load(Marshal.dump(FILE))
    S.apply(FILE, ['set interfaces eth1 cost 9', 'delete redistribute'])
    assert_equal before, FILE
  end

  # Config#tree is the file rip4rd read, defaults in: Config.new of it is
  # the same Config.
  def test_config_tree_reads_back_as_the_same_config
    c = RIP::Daemon::Config.new(FILE)
    assert_equal c.to_hash, RIP::Daemon::Config.new(S.apply({}, S.to_set(c.tree))).to_hash
  end
end
