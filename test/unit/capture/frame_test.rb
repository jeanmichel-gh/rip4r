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
require 'rip/capture/frame'
require 'rip/capture/pcap'
require_relative '../../support/capture_check'

# Frames dissected down to RIP: FRR's own captures, then frames built
# from them with a VLAN tag, in Linux cooked form, cut short, or wrong.
class Frame_Test < Test::Unit::TestCase
  include CaptureCheck

  F = RIP::Capture::Frame
  DIR = File.expand_path('../../fixtures', __dir__)
  NAMES = %w[v1 v2 text md5 md5rfc ripng].freeze

  def frames(name)
    File.open(File.join(DIR, "frr-#{name}.pcap"), 'rb') { |io| RIP::Capture::Pcap.new(io).each.map(&:data) }
  end

  def whole(frame, link: :ethernet)
    h = F.new(frame, link: link).to_h
    [{ name: 'frame', offset: 0, length: frame.bytesize, children: h[:fields] }, h]
  end

  # Every frame FRR's ripd and ripngd sent: each bit in one field, the
  # summary tcpdump's line, and nothing found wrong.
  def test_frrs_frames
    NAMES.each do |name|
      frames(name).each do |frame|
        root, h = whole(frame)
        assert_capture_reads(frame, root)
        assert_match(/\A(RIPv[12], (Request|Response), length: \d+|ripng-(req|resp) .*)\z/, h[:summary], name)
        assert_equal [], h[:errors], "#{name}: #{h[:summary]}"
      end
    end
  end

  def test_the_layers_of_a_frr_response
    frame = frames('v2').find { F.new(_1).summary.include?('Response') }
    h = F.new(frame).to_h
    assert_equal %w[Ethernet IPv4 UDP RIP], h[:fields].map { _1[:name] }
    udp = h[:fields][2][:children].to_h { [_1[:name], _1[:show]] }
    assert_equal ['520 RIP', '520 RIP'], udp.values_at('source port', 'destination port')
  end

  # One VLAN tag, then QinQ's two, written in the frame.
  def test_tagged_frames
    frame = frames('v2').first
    one = frame.byteslice(0, 12) + [0x8100, 10].pack('nn') + frame.byteslice(12..)
    two = frame.byteslice(0, 12) + [0x88a8, 20, 0x8100, 10].pack('nnnn') + frame.byteslice(12..)
    [one, two].each do |f|
      root, h = whole(f)
      assert_capture_reads(f, root)
      assert_equal 'RIPv2, Request, length: 24', h[:summary]
    end
  end

  # tcpdump -i any: Linux cooked v1, 16 octets in place of Ethernet's 14.
  def test_linux_cooked
    frame = frames('ripng').first
    sll = [0, 1, 6].pack('nnn') + "\x02\x00\x00\x00\x00\x01\x00\x00".b + frame.byteslice(12..)
    root, h = whole(sll, link: :sll)
    assert_capture_reads(sll, root)
    assert_equal 'ripng-req dump', h[:summary]
  end

  # A frame cut at any length is dissected as far as it goes, and never
  # raises.
  def test_frames_cut_short
    NAMES.each do |name|
      frame = frames(name).last
      (0..frame.bytesize).each do |n|
        h = F.new(frame.byteslice(0, n)).to_h
        assert_equal n, h[:length]
      end
    end
    rng = Random.new(5)
    200.times { F.new(rng.bytes(rng.rand(0..120))).to_h }
  end

  def test_a_message_too_short_to_read
    frame = frames('v2').first
    cut = frame.byteslice(0, 42) + "\x02".b
    h = F.new(cut).to_h
    assert_equal 'not RIP', h[:summary]
    assert(h[:errors].any? { _1.start_with?('RIP: a RIP message is at least 4 octets') })
  end

  # What Validation finds from the frame alone: here version 0.
  def test_findings_are_errors
    frame = frames('v2').first
    bad = frame.dup
    bad.setbyte(43, 0)
    h = F.new(bad).to_h
    assert(h[:errors].any? { _1.include?('version_zero') }, h[:errors].inspect)
  end

  # A query from another port: the port that is RIP's makes it RIP.
  def test_a_query_from_another_port
    frame = frames('v2').first
    q = frame.dup
    q[34, 2] = [5000].pack('n')
    h = F.new(q).to_h
    assert_equal 'RIPv2, Request, length: 24', h[:summary]
    assert_equal ['5000', '520 RIP'], h[:fields][2][:children].first(2).map { _1[:show] }
  end

  def test_udp_that_is_not_rip
    frame = frames('v2').first
    other = frame.dup
    other[34, 4] = [53, 53].pack('nn')
    h = F.new(other).to_h
    assert_equal 'not RIP', h[:summary]
    assert_equal 'payload', h[:fields].last[:name]
    assert_false F.new(other).rip?
  end
end
