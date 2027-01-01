#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
