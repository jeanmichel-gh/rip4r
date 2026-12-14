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
require 'socket'
require 'rip/daemon/udp'

# The UDP transport on lo, on a port of its own, without root: what it
# hands on, what it drops, and what the kernel refuses. The same on port
# 520 between namespaces is test/interop/daemon_test.rb.
class Udp_Test < Test::Unit::TestCase
  include RIP::Daemon

  def setup
    @port = 20_000 + rand(20_000)
    @got = Queue.new
    @logged = []
    @udp = Udp.new(port: @port, logger: ->(l, m) { @logged << [l, m] })
    @udp.on_packet = ->(octets, **k) { @got << [octets, k] }
    @udp.open('lo', address: '127.0.0.1/8')
    @peer = Socket.new(:INET, :DGRAM)
    @peer.bind(Addrinfo.udp('127.0.0.2', 0))
  end

  def teardown
    @udp.close
    @peer.close
  end

  def test_a_message_in_names_its_interface_source_and_port
    @peer.send('hello', 0, Addrinfo.udp('127.0.0.1', @port))
    octets, k = @got.pop(timeout: 5)
    assert_equal ['hello', { interface: 'lo', source: '127.0.0.2', port: @peer.local_address.ip_port }], [octets, k]
  end

  # A broadcast comes back to its sender; the interface's own address is
  # dropped, so the Router never hears itself.
  def test_what_comes_from_its_own_address_is_dropped
    @udp.deliver('mine', interface: 'lo', to: '127.255.255.255', port: @port)
    @peer.send('theirs', 0, Addrinfo.udp('127.0.0.1', @port))
    assert_equal 'theirs', @got.pop(timeout: 5).first
    assert_nil @got.pop(timeout: 0.2)
  end

  def test_deliver_sends_from_the_interfaces_port
    @udp.deliver('answer', interface: 'lo', to: '127.0.0.2', port: @peer.local_address.ip_port)
    assert IO.select([@peer], nil, nil, 5)
    octets, from = @peer.recvfrom(100)
    assert_equal ['answer', '127.0.0.1', @port], [octets, from.ip_address, from.ip_port]
  end

  def test_open_is_once_and_a_missing_interface_raises
    assert @udp.open('lo', address: '127.0.0.1/8')
    assert @udp.open?('lo')
    assert_raise(Errno::ENODEV) { @udp.open('rip4r-none0', address: '10.0.99.1/24') }
    assert_false @udp.open?('rip4r-none0')
  end

  def test_a_send_on_no_socket_or_refused_is_logged_not_raised
    @udp.deliver('x', interface: 'eth9', to: '224.0.0.9', port: @port)
    @udp.deliver('x' * 70_000, interface: 'lo', to: '127.0.0.2', port: @port)
    assert_equal 'send on eth9: no socket', @logged[0].last
    assert_match(/send to 127.0.0.2 on lo: Message too long/, @logged[1].last)
  end

  def test_the_links_state
    assert_equal :running, @udp.link('lo')
    assert_equal :gone, @udp.link('rip4r-none0')
  end

  # Released, the socket closes; opened again, it is bound anew.
  def test_release_then_open_again
    @udp.release('lo')
    assert_false @udp.open?('lo')
    @peer.send('lost', 0, Addrinfo.udp('127.0.0.1', @port))
    assert_nil @got.pop(timeout: 0.2)
    @udp.open('lo', address: '127.0.0.1/8')
    @peer.send('back', 0, Addrinfo.udp('127.0.0.1', @port))
    assert_equal 'back', @got.pop(timeout: 5).first
  end

  def test_after_close_nothing_opens
    @udp.close
    assert_raise(IOError) { @udp.open('lo', address: '127.0.0.1/8') }
  end
end
