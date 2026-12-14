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
require_relative '../../rip4r'

# RIP::Classful: RIP-1's view of addresses (RFC 2453 3.7, 4.3).
class Classful_Test < Test::Unit::TestCase
  C = RIP::Classful

  def test_the_natural_length_of_each_class
    assert_equal [8, 8, 16, 16, 24, 24, nil, nil],
                 %w[0.0.0.0 127.0.0.1 128.0.0.0 191.255.0.0 192.0.0.0 223.1.1.0 224.0.0.9 255.255.255.255]
                 .map { C.natural_length(_1) }
  end

  def test_the_classful_network
    assert_equal ['10.0.0.0/8', '172.16.0.0/16', '192.168.1.0/24', nil],
                 %w[10.1.2.3 172.16.9.9 192.168.1.77 224.0.0.9].map { C.network(_1) }
  end

  # A receiver in the network uses its interface's mask; outside it, the
  # natural mask; a host part left over makes a host route (3.7).
  def test_what_a_rip1_receiver_makes_of_an_address
    i = '10.1.1.1/24'
    assert_equal 0, C.receive_length('0.0.0.0', i)
    assert_equal 24, C.receive_length('10.1.2.0', i)
    assert_equal 32, C.receive_length('10.1.2.5', i)
    assert_equal 8, C.receive_length('10.0.0.0', i)
    assert_equal 16, C.receive_length('172.16.0.0', i)
    assert_equal 32, C.receive_length('172.16.0.1', i)
    assert_equal 24, C.receive_length('192.168.5.0', i)
    assert_equal 32, C.receive_length('224.0.0.0', i)
    assert_equal 16, C.receive_length('172.16.0.0', nil)
  end

  def test_what_rip1_sends_inside_its_network
    i = '10.1.1.1/24'
    assert_equal [:send, '10.1.2.0/24'], C.rip1_view('10.1.2.0/24', i)
    assert_equal [:send, '10.1.5.5/32'], C.rip1_view('10.1.5.5/32', i)
    assert_equal [:send, '10.0.0.0/8'], C.rip1_view('10.0.0.0/8', i)
    assert_equal [:suppress, :other_mask], C.rip1_view('10.1.2.64/26', i)
    assert_equal [:suppress, :other_mask], C.rip1_view('10.4.0.0/16', i)
  end

  def test_what_rip1_sends_across_a_border
    i = '192.168.1.1/24'
    assert_equal [:summary, '10.0.0.0/8'], C.rip1_view('10.1.2.0/24', i)
    assert_equal [:summary, '10.0.0.0/8'], C.rip1_view('10.1.2.64/26', i)
    assert_equal [:suppress, :host_across_border], C.rip1_view('10.1.5.5/32', i)
    assert_equal [:send, '172.16.0.0/16'], C.rip1_view('172.16.0.0/16', i)
  end

  def test_rip1_never_sends_a_supernet_and_always_the_default
    assert_equal [:suppress, :supernet], C.rip1_view('10.0.0.0/7', '10.1.1.1/24')
    assert_equal [:suppress, :supernet], C.rip1_view('192.168.0.0/16', '10.1.1.1/24')
    assert_equal [:suppress, :not_classful], C.rip1_view('224.0.0.0/4', '10.1.1.1/24')
    assert_equal [:send, '0.0.0.0/0'], C.rip1_view('0.0.0.0/0', '10.1.1.1/24')
  end
end
