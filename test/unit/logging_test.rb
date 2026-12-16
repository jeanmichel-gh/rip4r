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
require 'stringio'
require 'rip/logging'

# Where log lines go: a callable, its level a floor, its time the clock's.
class Logging_Test < Test::Unit::TestCase
  include RIP

  def test_lines_from_the_level_up_with_the_clocks_time
    io = StringIO.new
    clock = Runtime::ManualClock.new(wall_start: Time.utc(2026, 12, 14, 9, 30, 0.25))
    log = Logging.to_io(io, level: :warn, clock: clock)
    log.call(:info, 'not shown')
    log.call(:warn, 'eth1: 10.0.12.9 sent version 0')
    log.call(:error, 'gone')
    assert_equal "2026-12-14T09:30:00.250Z WARN eth1: 10.0.12.9 sent version 0\n2026-12-14T09:30:00.250Z ERROR gone\n",
                 io.string
  end

  def test_an_unknown_level_is_refused
    assert_raise(ArgumentError) { Logging.to_io(StringIO.new, level: :verbose) }
  end

  def test_null_writes_nothing
    assert_nil Logging.null.call(:error, 'x')
  end
end
