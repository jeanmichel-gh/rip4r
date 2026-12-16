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
require_relative '../../../rip4r'

# Copied from isis, test/unit/runtime/clock_test.rb, for test-unit.
class TestManualClock < Test::Unit::TestCase
  def test_starts_where_told
    assert_equal 0.0, RIP::Runtime::ManualClock.new.now
    assert_equal 5.0, RIP::Runtime::ManualClock.new(5).now
  end

  def test_advance_moves_forward
    clock = RIP::Runtime::ManualClock.new
    clock.advance(1.5)
    clock.advance(2)
    assert_equal 3.5, clock.now
  end

  def test_cannot_go_back
    clock = RIP::Runtime::ManualClock.new(10)
    assert_raise(ArgumentError) { clock.advance(-1) }
    assert_raise(ArgumentError) { clock.set(9) }
    assert_equal 10.0, clock.now
  end

  def test_set_to_same_or_later
    clock = RIP::Runtime::ManualClock.new(10)
    clock.set(10)
    clock.set(12)
    assert_equal 12.0, clock.now
  end
end

class TestMonotonicClock < Test::Unit::TestCase
  def test_never_goes_back
    clock = RIP::Runtime::MonotonicClock.new
    readings = Array.new(100) { clock.now }
    assert_equal readings.sort, readings
    assert_kind_of Float, readings.first
  end
end
