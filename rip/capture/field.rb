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

module RIP
  # A packet capture's fields, in the shape routescope's packet pane reads
  # and bfd4r's, ldp4r's and ospfv2's dissectors print:
  #
  #   { name:, offset:, length:, value:, show:, mask:, children: }
  #
  # offset and length are in octets from the start of the frame. mask is
  # a field's bits within its octets, for one that is not whole octets.
  # value is what the wire holds: an Integer, or the octets as hex. show
  # is the text for a person. Keys with no value are left out.
  #
  # Message#to_capture, each Entry's and each Auth's build theirs with
  # these; rip/capture/frame.rb, the layers below RIP, too.
  module Capture
    module_function

    def field(name, offset, length, value = nil, show = nil, mask: nil, children: nil)
      h = { name: name, offset: offset, length: length }
      h[:value] = value unless value.nil?
      h[:show] = show unless show.nil?
      h[:mask] = mask if mask
      h[:children] = children if children && !children.empty?
      h
    end

    def hex(octets)
      octets.unpack1('H*')
    end

    # The fields of octets read as big endian numbers, one per [name,
    # length, show], from off: show is a String, a Proc of the value, or
    # nil.
    def numbers(octets, off, layout)
      at = 0
      layout.map do |name, len, show|
        v = octets.byteslice(at, len).bytes.reduce(0) { (_1 << 8) | _2 }
        f = field(name, off + at, len, v, show.respond_to?(:call) ? show.call(v) : show)
        at += len
        f
      end
    end

    # An address field, its octets as hex, shown as text.
    def address(name, octets, at, len, off)
      field(name, off + at, len, hex(octets.byteslice(at, len)), Codec.address_text(octets.byteslice(at, len)))
    end
  end
end
