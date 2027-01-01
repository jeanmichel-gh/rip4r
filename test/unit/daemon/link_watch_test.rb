#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'rip/daemon/link_watch'

# LinkWatch reads netlink datagrams: a link message in one of them is a
# change, anything else is not. The watch itself runs in
# test/interop/links_test.rb, with links that lose carrier.
class LinkWatch_Test < Test::Unit::TestCase
  W = RIP::Daemon::LinkWatch

  def message(type, body = "\0" * 16)
    len = 16 + body.bytesize
    [len, type, 0, 1, 0].pack('LSSLL') + body + ("\0" * ((4 - (len % 4)) % 4))
  end

  def test_a_link_message_is_a_change
    assert W.link_changed?(message(W::RTM_NEWLINK))
    assert W.link_changed?(message(W::RTM_DELLINK))
  end

  def test_another_message_is_not
    assert_false W.link_changed?(message(24))
    assert_false W.link_changed?(''.b)
  end

  def test_a_link_message_after_another_in_one_datagram
    assert W.link_changed?(message(24, "\0" * 13) + message(W::RTM_NEWLINK))
  end

  def test_a_length_too_short_stops_the_reading
    assert_false W.link_changed?([8, W::RTM_NEWLINK, 0, 0, 0].pack('LSSLL'))
  end

  # Joining the group needs no privilege. The start calls the block
  # once, for what changed before it subscribed.
  def test_it_starts_and_stops_without_root
    calls = 0
    w = W.new { calls += 1 }.start
    assert_equal 1, calls
    assert w.running?
    w.stop
    assert_false w.running?
  end
end
