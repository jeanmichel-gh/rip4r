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
require 'rip/kernel/netlink'

# Kernel::Netlink on a fake socket: the requests it sends, and what it
# makes of the kernel's answers. The same against the kernel is
# test/interop/kernel_test.rb.
class Netlink_Test < Test::Unit::TestCase
  include RIP
  N = Kernel::Netlink

  # Answers each request with what the test queued: an errno, a dump,
  # or nothing.
  class FakeSocket
    attr_reader :sent

    def initialize
      @sent = []
      @answers = []
      @out = []
    end

    def answer(kind) = @answers << kind

    def send(msg, _flags, _addr)
      @sent << msg
      _, _, _, seq, = msg.unpack('LSSLL')
      a = @answers.shift || 0
      case a
      when Integer then @out << reply(N::NLMSG_ERROR, 0, seq, [-a, msg[0, 16]].pack('l') + msg[0, 16])
      when Array then @out << a.map { |body| reply(N::RTM_NEWROUTE, N::NLM_F_MULTI, seq, body) }.join +
                              reply(N::NLMSG_DONE, N::NLM_F_MULTI, seq, [0].pack('l'))
      end
      msg.bytesize
    end

    def recv_nonblock(_len, exception: true)
      _ = exception
      @out.shift || :wait_readable
    end

    def wait_readable(_timeout) = !@out.empty?
    def closed? = false
    def close; end

    private

    def reply(type, flags, seq, body)
      len = 16 + body.bytesize
      [len, type, flags, seq, 0].pack('LSSLL') + body + ("\0" * ((4 - (len % 4)) % 4))
    end
  end

  ROUTE = Kernel::Route.new(prefix: '10.9.0.0/16', gateway: '10.0.12.2', interface: 'eth1', metric: 120)

  def setup
    @sock = FakeSocket.new
    @nl = N.new(socket: @sock, links: -> { { 'eth1' => 7 } }, clock: Runtime::ManualClock.new, timeout: 0.1)
  end

  # rtmsg and attributes, in host order: linux/rtnetlink.h's layout.
  def test_an_add_names_the_prefix_metric_gateway_interface_and_protocol_189
    type, flags, body = @nl.message(:add, ROUTE)
    assert_equal [N::RTM_NEWROUTE, N::NLM_F_CREATE | N::NLM_F_EXCL], [type, flags]
    assert_equal [Socket::AF_INET, 16, 0, 0, 254, 189, 0, 1, 0], body.unpack('CCCCCCCCL')
    attrs = []
    off = 12
    while off < body.bytesize
      len, t = body.byteslice(off, 4).unpack('SS')
      attrs << [t, body.byteslice(off + 4, len - 4)]
      off += (len + 3) & ~3
    end
    assert_equal [[N::RTA_TABLE, [254].pack('L')], [N::RTA_DST, "\x0a\x09\x00\x00".b],
                  [N::RTA_PRIORITY, [120].pack('L')], [N::RTA_GATEWAY, "\x0a\x00\x0c\x02".b],
                  [N::RTA_OIF, [7].pack('l')]], attrs
  end

  # A delete names our protocol, so the kernel refuses to delete
  # another's route at the key (measured: one naming none deletes it).
  def test_a_delete_names_protocol_189_and_no_next_hop
    type, flags, body = @nl.message(:delete, ROUTE)
    assert_equal [N::RTM_DELROUTE, 0, 189], [type, flags, body.unpack('CCCCCCCCL')[5]]
    assert_equal 12 + 8 + 8 + 8, body.bytesize
  end

  def test_a_replace_is_not_exclusive
    assert_equal N::NLM_F_REPLACE, @nl.message(:replace, ROUTE)[1]
  end

  def test_the_requests_ask_for_an_ack
    @nl.add(ROUTE)
    _, type, flags, = @sock.sent.last.unpack('LSSLL')
    assert_equal [N::RTM_NEWROUTE, N::NLM_F_REQUEST | N::NLM_F_ACK | N::NLM_F_CREATE | N::NLM_F_EXCL], [type, flags]
  end

  def test_the_kernels_answers
    @sock.answer(Errno::EEXIST::Errno)
    assert_raise_message('another route to 10.9.0.0/16 with metric 120 is in the kernel') { @nl.add(ROUTE) }
    @sock.answer(Errno::ESRCH::Errno)
    assert_nil @nl.delete(ROUTE), 'gone already is done'
    @sock.answer(Errno::ENOENT::Errno)
    @sock.answer(0)
    assert_nil @nl.replace(ROUTE), 'a replace of a route gone is an add'
    assert_equal [N::NLM_F_REPLACE, N::NLM_F_CREATE | N::NLM_F_EXCL], @sock.sent.last(2).map { _1.unpack('LSS')[2] & 0x700 }
    @sock.answer(Errno::ENETUNREACH::Errno)
    assert_raise_message('Network is unreachable') { @nl.add(ROUTE) }
    @sock.answer(:nothing)
    assert_raise(Kernel::Uncertain) { @nl.add(ROUTE) }
  end

  def test_an_unknown_interface_is_an_error_before_any_request
    assert_raise_message('no interface eth9') { @nl.add(ROUTE.dup.tap { _1.interface = 'eth9' }) }
    assert_equal [], @sock.sent
  end

  # A link deleted and made again has another index: once told links
  # changed, the next route names the new one (found by
  # test/interop/links_test.rb, where the old index made the kernel
  # answer "Network is unreachable").
  def test_a_link_made_again_is_read_again
    index = 7
    nl = N.new(socket: @sock, links: -> { { 'eth1' => index } }, clock: Runtime::ManualClock.new)
    nl.add(ROUTE)
    index = 9
    nl.links_changed
    nl.add(ROUTE)
    assert_equal [7, 9], @sock.sent.map { _1[-4..].unpack1('l') }
  end

  # A dump keeps our protocol's routes in our table, read back whole.
  def test_dump_reads_ours_back
    other = N.new(protocol: 4, socket: FakeSocket.new, links: -> { { 'eth1' => 7 } }, clock: Runtime::ManualClock.new)
    static = other.message(:add, ROUTE.dup.tap { _1.prefix = '10.8.0.0/16' })[2]
    @sock.answer([@nl.message(:add, ROUTE)[2], static])
    assert_equal [Kernel::Route.new(prefix: '10.9.0.0/16', gateway: '10.0.12.2', interface: 'eth1', metric: 120,
                                    protocol: 189)], @nl.dump
    @sock.answer([@nl.message(:add, ROUTE)[2], static])
    assert_equal %w[10.9.0.0/16 10.8.0.0/16], @nl.dump(protocols: [189, 4]).map(&:prefix)
  end
end
