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
require 'rip/runtime/loop'

# rip4r-sim's one thread: packets and calls in the order they came,
# timers when due, and a raise answered to its caller.
class Loop_Test < Test::Unit::TestCase
  include RIP

  def setup
    @got = Thread::Queue.new
    @errors = []
    @loop = Runtime::Loop.new(logger: ->(_, m) { @errors << m }) do |octets, **meta|
      raise 'bad' if octets == 'bad'

      @got << [octets, meta, Thread.current]
    end
  end

  def teardown
    @loop.stop
  end

  def test_inline_before_start
    assert_equal 3, @loop.on_loop { 1 + 2 }
    refute @loop.running?
  end

  def test_packets_calls_and_timers_on_its_thread
    @loop.start
    assert @loop.running?
    @loop.push_packet('bad')
    @loop.push_packet('one', source: '10.0.0.1')
    octets, meta, thread = @got.pop
    assert_equal ['one', { source: '10.0.0.1' }], [octets, meta]
    assert_equal ['packet: RuntimeError: bad'], @errors, 'logged, and the loop goes on'
    assert_same thread, @loop.on_loop { Thread.current }
    fired = Thread::Queue.new
    @loop.on_loop { @loop.scheduler.after(0.05) { fired << Thread.current } }
    assert_same thread, fired.pop(timeout: 2)
    e = assert_raise(ArgumentError) { @loop.on_loop { raise ArgumentError, 'refused' } }
    assert_equal 'refused', e.message
  end
end
