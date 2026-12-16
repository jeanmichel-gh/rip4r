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
require_relative '../../support/frr_rip'

# The check that FRR kept the lines under `router rip`, on what FRR
# 10.5.1 printed in its container: round 26 of 60, which dropped every
# line after `network eth0`, and a round that kept them all.
class FrrRipDropped_Test < Test::Unit::TestCase
  LINES = ['key chain k', 'key 7', 'key-string secret',
           'interface eth0', 'ip rip authentication mode md5 auth-length rfc', 'ip rip authentication key-chain k',
           'router rip', 'network eth0', 'network ext0', 'passive-interface ext0', 'timers basic 5 15 10'].freeze

  ROUND_26 = <<~TEXT
    interface eth0
     ip rip authentication key-chain k
     ip rip authentication mode md5 auth-length rfc
    exit
    !
    router rip
     network eth0
    exit
    !
  TEXT

  KEPT = <<~TEXT
    interface eth0
     ip rip authentication key-chain k
     ip rip authentication mode md5 auth-length rfc
    exit
    !
    router rip
     network eth0
     network ext0
     passive-interface ext0
     timers basic 5 15 10
    exit
    !
  TEXT

  def test_the_lines_dropped_under_router_rip
    assert_equal ['network ext0', 'passive-interface ext0', 'timers basic 5 15 10'],
                 FrrRip.dropped(LINES, ROUND_26)
  end

  def test_none_when_frr_kept_them_in_its_own_order
    assert_equal [], FrrRip.dropped(LINES, KEPT)
    assert_equal [], FrrRip.dropped(LINES.reverse.take(4).reverse.unshift('router rip'), KEPT)
  end

  def test_all_when_router_rip_is_missing
    assert_equal ['network eth0'], FrrRip.dropped(['router rip', 'network eth0'], "interface eth0\nexit\n")
  end

  def test_only_router_rip_s_own_lines
    assert_equal [], FrrRip.dropped(['router rip', 'network eth0', 'interface eth1', 'ip rip receive version 2'],
                                    "router rip\n network eth0\nexit\n")
  end

  def test_sent_again_until_kept
    sent = 0
    _out, err = capture_output do
      FrrRip.configure_kept(LINES, configure: ->(_) { sent += 1 }, running: -> { sent >= 2 ? KEPT : ROUND_26 }, settle: 0)
    end
    assert_equal 2, sent
    assert_match(/FRR dropped network ext0, passive-interface ext0, timers basic 5 15 10 from router rip/, err)
  end

  def test_an_error_with_frr_s_configuration_when_never_kept
    error = assert_raise(RuntimeError) do
      FrrRip.configure_kept(LINES, configure: ->(_) {}, running: -> { ROUND_26 }, within: 0, settle: 0)
    end
    assert_match(/lacks network ext0, passive-interface ext0, timers basic 5 15 10 under router rip/, error.message)
  end
end
