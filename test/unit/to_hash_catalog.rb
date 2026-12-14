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

require 'rip4r'

# One to_hash per codec class, at least, as bgp4r's, bfd4r's and
# ldp4r's test/unit/to_hash_catalog.rb: each builds its object and comes
# back the same, from the hash and from the wire. to_hash_catalog_test.rb
# checks that every codec class has an entry.
module ToHashCatalog
  ENTRIES = [
    [RIP::Entry::V1, { address: '10.1.0.0', metric: 2 }],
    [RIP::Entry::V1, { address: '0.0.0.0', metric: 16, afi: 0, must_be_zero: [1, 2, 3] }],
    [RIP::Entry::V2, { prefix: '10.1.0.0/16', metric: 2, tag: 7, next_hop: '10.0.0.3' }],
    [RIP::Entry::V2, { address: '10.1.0.0', mask: '255.0.255.0', metric: 0, afi: 0xffff }],
    [RIP::Entry::V2, { prefix: '10.1.0.0/16', metric: 2, extra: "\xab\xcd".b }],
    [RIP::Entry::Ng, { prefix: '2001:db8::/48', metric: 1, tag: 9 }],
    [RIP::Entry::NgNextHop, { next_hop: 'fe80::1', must_be_zero: [1, 2] }],
    [RIP::Auth::Password, { type: :password, password: 'secret' }],
    [RIP::Auth::Password, { type: :password, password: 'pw', extra: "\\xab".b }],
    [RIP::Auth::Crypto, { type: :crypto, key_id: 1, sequence: 7, digest: "\xab".b * 16 }],
    [RIP::Auth::Crypto, { type: :crypto, key_id: 1, sequence: 0, trailer: "\x01".b, packet_length: 3,
                          auth_data_length: 20, reserved: [0, 1] }],
    [RIP::Auth::Unknown, { type: 9, value: "\x01".b * 16 }],
    [RIP::Message, { command: :response, version: 2, entries: [{ prefix: '10.1.0.0/16', metric: 2 }] }],
    [RIP::Message, { command: :request, version: 1, entries: [{ address: '0.0.0.0', metric: 16, afi: 0 }] }],
    [RIP::Message, { command: :response, version: 2, auth: { type: :crypto, key_id: 1, sequence: 3, digest: 'd' },
                     entries: [{ prefix: '10.1.0.0/16', metric: 2 }] }],
    [RIP::Message, { command: 9, version: 0, entries: [], must_be_zero: 1, extra: "\x01".b }],
    [RIP::Message::Ng, { command: :response, version: 1,
                         entries: [{ next_hop: 'fe80::1' }, { prefix: '2001:db8::/48', metric: 1 }] }]
  ].freeze

  # The object a catalog hash builds.
  def self.build(klass, input)
    klass <= RIP::Auth::Base ? RIP::Auth.new(input) : klass.new(input)
  end

  # Every class that encodes a part of a message.
  # The library's codec classes: those named under RIP::, so a class a
  # test makes is not counted.
  def self.codec_classes
    ObjectSpace.each_object(Class).select do |c|
      c.name&.start_with?('RIP::') && (c <= RIP::Message || (c < RIP::Entry) || (c < RIP::Auth::Base))
    end
  end
end
