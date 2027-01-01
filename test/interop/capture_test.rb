#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'json'
require 'timeout'
require_relative '../../rip4r'
require_relative '../support/rip4rd_lab'

# rip4r capture live, as root, next to two rip4rd in namespaces:
#
#   x eth1 10.0.12.1 --- 10.0.12.2 eth1 y
#
# The capture runs in x's namespace, as routescope runs it in the node's.
# Its capture line comes once tcpdump has the interface open, and only
# then do the routers start, so their first requests are in it
# (routescope docs/design/capture-several.md, contract 2).
class Capture_Interop_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting

  ROOT = File.expand_path('../..', __dir__)
  X = { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24' } }, 'redistribute' => [{ 'prefix' => '10.9.0.0/16' }] }.freeze
  Y = { 'interfaces' => { 'eth1' => { 'address' => '10.0.12.2/24' } } }.freeze

  def setup
    Rip4rdLab.need(self)
    unless system('which tcpdump > /dev/null')
      ENV['RIP4R_REQUIRE_FRR'] ? flunk('RIP4R_REQUIRE_FRR is set: needs tcpdump') : omit('needs tcpdump')
    end
    @lab = Rip4rdLab.new('rip4r-p').namespaces('x', 'y')
    @lab.link('x', 'eth1', '10.0.12.1/24', 'y', 'eth1', '10.0.12.2/24')
  end

  def teardown
    @io&.close unless @io&.closed?
    @lab&.stop
  end

  # Starts the capture in x's namespace; answers its capture line.
  def capture(*args)
    @io = IO.popen(['ip', 'netns', 'exec', @lab.ns('x'), RbConfig.ruby, "#{ROOT}/exe/rip4r", 'capture', *args],
                   err: File::NULL)
    line(10)['capture']
  end

  def line(seconds)
    Timeout.timeout(seconds) { JSON.parse(@io.gets || flunk("the capture ended\n#{@lab.logs}")) }
  end

  def packets(count, seconds)
    Timeout.timeout(seconds) { Array.new(count) { line(seconds)['packet'] } }
  end

  def test_on_the_interface
    head = capture('-i', 'eth1', '-c', '4')
    assert_equal %w[eth1 ethernet frame], head.values_at('interface', 'link', 'unit')
    @lab.rip4rd('x', X)
    @lab.rip4rd('y', Y)
    got = packets(4, 30)
    sources = got.map { _1['fields'][1]['show'].split(' > ').first }
    assert_equal %w[10.0.12.1 10.0.12.2], sources.uniq.sort
    assert(got.any? { _1['summary'] == 'RIPv2, Request, length: 24' }, got.map { _1['summary'] }.inspect)
    assert(got.any? { _1['summary'].start_with?('RIPv2, Response') }, got.map { _1['summary'] }.inspect)
    assert_equal [[]], got.map { _1['errors'] }.uniq
  end

  # tcpdump -i any: Linux cooked, and only RIP printed.
  def test_on_any
    head = capture('-i', 'any', '-c', '2')
    assert_equal %w[any sll], head.values_at('interface', 'link')
    @lab.rip4rd('x', X)
    @lab.rip4rd('y', Y)
    got = packets(2, 30)
    assert_equal ['Linux cooked capture'], got.map { _1['fields'].first['name'] }.uniq
    assert(got.all? { _1['summary'].start_with?('RIPv2') }, got.map { _1['summary'] }.inspect)
  end
end
