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
require_relative '../../support/fault_matrix'

# docs/fault-matrix.md is written by test/interop/fault_matrix_test.rb,
# which needs root. This needs none: it fails when the catalog or the
# behaviours gain or lose an entry the document does not show, so one
# cannot go in without the matrix being run again (rip.md, step 5). As
# bfd4r's and ldp4r's.
class FaultMatrixDoc_Test < Test::Unit::TestCase
  DOC = File.expand_path('../../../docs/fault-matrix.md', __dir__)

  def table(heading)
    part = File.read(DOC).split(/^## /).find { _1.start_with?(heading) } or flunk("no section #{heading}")
    part.lines.grep(/\A\| `/).to_h { |l| [l[/\A\| `([^`]+)`/, 1], l.split(' | ').map(&:strip)] }
  end

  def test_every_catalog_entry_and_the_control_have_a_row
    assert_equal %w[valid] + RIP::Fault.names.map(&:to_s), table('The faults').keys
  end

  def test_each_row_says_what_the_rfc_expects_as_the_catalog_does
    rows = table('The faults')
    RIP::Fault.catalog.each do |e|
      want = "#{FaultMatrix::EXPECT.fetch(e[:action])} (#{e[:rfc].sub('RFC ', '')})"
      assert_equal want, rows[e[:name].to_s][2], e[:name].to_s
    end
  end

  def test_every_behaviour_has_a_row
    assert_equal RIP::Behaviour::SCRIPTS.keys.map(&:to_s), table('The behaviours').keys
  end

  def test_no_cell_differs_from_the_rfc
    refute_match(/^\|.*\*\*/, File.read(DOC))
  end

  def test_it_says_it_is_generated
    assert_match(%r{\*\*Generated\*\* by `test/interop/fault_matrix_test.rb` on \d{4}-\d\d-\d\d, Linux \S+,},
                 File.read(DOC))
  end
end

# The words of a cell, and when one agrees with the RFC.
class FaultMatrixCells_Test < Test::Unit::TestCase
  M = { received: true, discarded: false, learned: {}, found: [] }.freeze

  def test_cells
    assert_equal 'not run: why', FaultMatrix.cell(not_run: 'why')
    assert_equal 'not received: the kernel dropped it', FaultMatrix.cell(received: false)
    assert_equal 'discarded; found: version_zero', FaultMatrix.cell(M.merge(discarded: true, found: ['version_zero']))
    assert_equal 'learned 10.1.0.0/16 via 10.0.12.2; found: bad_metric',
                 FaultMatrix.cell(M.merge(learned: { '10.1.0.0/16' => '10.0.12.2' }, found: ['bad_metric']))
    assert_equal 'learned 4 routes', FaultMatrix.cell(M.merge(learned: (1..4).to_h { ["10.#{_1}.0.0/16", nil] }))
    assert_equal 'learned nothing', FaultMatrix.cell(M)
  end

  def test_agreement
    ours = M.merge(learned: { '10.1.0.0/16' => '10.0.12.2' })
    assert_true FaultMatrix.agrees?(:discard, M.merge(discarded: true))
    assert_true FaultMatrix.agrees?(:discard, received: false)
    assert_false FaultMatrix.agrees?(:discard, ours)
    assert_true FaultMatrix.agrees?(:ignore_entry, ours)
    assert_false FaultMatrix.agrees?(:ignore_entry, M.merge(learned: ours[:learned].merge('10.3.0.0/16' => nil)))
    assert_true FaultMatrix.agrees?(:use_sender, ours)
    assert_false FaultMatrix.agrees?(:use_sender, M.merge(learned: { '10.1.0.0/16' => '10.9.9.9' }))
    assert_true FaultMatrix.agrees?(:accept, ours)
    assert_nil FaultMatrix.agrees?(:record, ours)
    assert_nil FaultMatrix.agrees?(:discard, not_run: 'why')
    assert_equal '**learned 10.1.0.0/16 via 10.0.12.2**', FaultMatrix.shown(:discard, ours)
  end
end
