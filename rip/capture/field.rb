#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
