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

require 'ipaddr'

module RIP
  # RIP-1's view of an address: the classful network it falls in, and
  # what a RIP-1 router takes an entry to be (RFC 2453 3.7, 4.3).
  #
  # IPv4 only. Class A is 0 to 127 with a /8, B 128 to 191 with a /16,
  # C 192 to 223 with a /24. 224 and above have no natural mask here.
  module Classful
    module_function

    # The natural prefix length of an address, or nil above class C.
    def natural_length(address)
      first = IPAddr.new(address.to_s).to_i >> 24
      if first < 128 then 8
      elsif first < 192 then 16
      elsif first < 224 then 24
      end
    end

    # The classful network of an address, as "10.0.0.0/8".
    def network(address)
      len = natural_length(address) or return nil
      "#{IPAddr.new(address.to_s).mask(len)}/#{len}"
    end

    # The prefix length a RIP-1 receiver gives an entry's address
    # (3.7): 0 for 0.0.0.0, the default route; the natural mask for a
    # network number, with nothing set past it ("128.6.0.0 is a network
    # number"); the subnet mask of the interface when the address is in
    # the interface's classful network; else the natural mask. An
    # address with bits set past that mask is a host, /32.
    def receive_length(address, interface_prefix)
      return 0 if address.to_s == '0.0.0.0'

      len = natural_length(address) or return 32
      return len if IPAddr.new(address.to_s).mask(len).to_s == address.to_s

      if interface_prefix
        ifaddr, iflen = interface_prefix.to_s.split('/')
        len = Integer(iflen) if network(ifaddr) == network(address)
      end
      IPAddr.new(address.to_s).mask(len).to_s == address.to_s ? len : 32
    end

    # What a route becomes when sent in RIP-1, or in RIP-1 compatibility,
    # on an interface (3.7, 4.3). One of:
    #
    #   [:send, prefix]     as it is
    #   [:summary, prefix]  folded into its classful network, at a border
    #   [:suppress, why]    not sent
    #
    # Inside its classful network, on an interface of that network, a
    # subnet goes only with the interface's own mask, which the receiver
    # knows; a host route goes too. Across a border, a subnet becomes its
    # network and a host route inside a network is not sent. A supernet,
    # shorter than its natural mask, is never sent.
    def rip1_view(prefix, interface_prefix)
      address, len = prefix.split('/')
      len = Integer(len)
      return [:send, prefix] if len.zero? && address == '0.0.0.0'

      natural = natural_length(address) or return [:suppress, :not_classful]
      return [:suppress, :supernet] if len < natural
      return [:send, prefix] if len == natural

      ifaddr, iflen = interface_prefix.split('/')
      if network(ifaddr) == network(address)
        return [:send, prefix] if len == 32 || len == Integer(iflen)

        return [:suppress, :other_mask]
      end
      return [:suppress, :host_across_border] if len == 32

      [:summary, network(address)]
    end
  end
end
