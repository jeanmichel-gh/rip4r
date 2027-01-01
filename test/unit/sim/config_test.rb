#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'tempfile'
require 'rip/sim/config'

class SimConfig_Test < Test::Unit::TestCase
  include RIP

  def test_a_file
    c = Sim::Config.new('interface' => 'eth1', 'address' => '10.0.12.2/24')
    assert_equal ['eth1', '10.0.12.2', 24, '10.0.12.2/24', '127.0.0.1:8080'],
                 [c.interface, c.address, c.length, c.cidr, c.api]
    assert_equal '0.0.0.0:9000', Sim::Config.new(interface: 'e', address: '10.0.0.1/8', api: '0.0.0.0:9000').api
  end

  def test_load
    f = Tempfile.create(%w[rip4r-sim .yml])
    f.write("interface: eth1\naddress: 10.0.12.2/24\n")
    f.close
    assert_equal 'eth1', Sim::Config.load(f.path).interface
    assert_raise(Sim::Config::Error) { Sim::Config.load("#{f.path}.none") }
  ensure
    File.delete(f.path) if f
  end

  def test_refused_by_name
    {
      { 'interfaces' => {} } => /interfaces: that is rip4rd's file/,
      { 'interface' => 'eth1', 'address' => '10.0.12.2/24', 'colour' => 1 } => /unknown key colour/,
      { 'address' => '10.0.12.2/24' } => /interface: .* is required/,
      { 'interface' => 'eth1' } => /address: .* is required/,
      { 'interface' => 'eth1', 'address' => '10.0.12.2' } => /needs its length/,
      { 'interface' => 'eth1', 'address' => 'ten/24' } => /is not an address/,
      { 'interface' => 'eth1', 'address' => '10.0.12.2/40' } => /length 40/,
      { 'interface' => 'eth1', 'address' => '2001:db8::1/64' } => /not IPv4/
    }.each do |hash, message|
      e = assert_raise(Sim::Config::Error, hash.inspect) { Sim::Config.new(hash) }
      assert_match(message, e.message)
    end
    assert_raise(Sim::Config::Error) { Sim::Config.new([]) }
  end
end
