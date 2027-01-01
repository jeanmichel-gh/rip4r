#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
