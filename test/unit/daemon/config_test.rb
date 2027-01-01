#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'tmpdir'
require 'json'
require 'rip4r'
require 'rip/daemon/config'

# rip4rd's file: what it takes, what it refuses by name, and what
# show.configuration gives of it.
class Config_Test < Test::Unit::TestCase
  include RIP

  FULL = {
    'socket' => '@lab-r1',
    'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'cost' => 2, 'send' => 'compat', 'receive' => 'rip2',
                                  'split_horizon' => 'simple', 'password' => 'secret' },
                      'eth2' => { 'address' => '10.0.13.1/24', 'send' => 'none' } },
    'timers' => { 'update' => 5, 'timeout' => 15, 'garbage' => 10 },
    'halfway' => false,
    'policy' => 'strict',
    'redistribute' => [{ 'prefix' => '10.9.0.0/16', 'metric' => 2, 'tag' => 7 }, { 'prefix' => '10.8.0.0/16' }]
  }.freeze

  def config(h) = Daemon::Config.new(h)

  def refused(h)
    assert_raise(Daemon::Config::Error) { config(h) }.message
  end

  def test_the_defaults
    c = config({})
    assert_equal ['@rip4rd', {}, {}, true, :rfc, []], [c.socket, c.interfaces, c.timers, c.halfway, c.policy, c.redistribute]
    assert_equal({ timers: {}, halfway: true, policy: :rfc }, c.router_options)
  end

  def test_every_key
    c = config(FULL)
    assert_equal({ address: '10.0.12.1/24', cost: 2, send: :compat, receive: :rip2, split_horizon: :simple,
                   password: 'secret' }, c.interfaces['eth1'])
    assert_equal({ address: '10.0.13.1/24', send: :none }, c.interfaces['eth2'])
    assert_equal({ timers: { update: 5.0, timeout: 15.0, garbage: 10.0 }, halfway: false, policy: :strict },
                 c.router_options)
    assert_equal [{ prefix: '10.9.0.0/16', metric: 2, tag: 7 }, { prefix: '10.8.0.0/16', metric: 1 }], c.redistribute
  end

  # rip4rd masks its secrets itself, so none leaves the read API (rip.md).
  def test_show_configuration_masks_each_password
    shown = config(FULL).shown
    assert_equal 'redacted', shown[:interfaces]['eth1'][:password]
    refute shown[:interfaces]['eth2'].key?(:password)
    assert_not_include JSON.generate(shown), 'secret'
    assert_equal 'secret', config(FULL).interfaces['eth1'][:password], 'the running value is kept'
  end

  def test_unknown_keys_are_refused_by_name
    assert_equal 'unknown key interface', refused('interface' => {})
    assert_equal 'unknown key of interface eth1 metric',
                 refused('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'metric' => 1 } })
    assert_equal 'unknown timer flush', refused('timers' => { 'flush' => 1 })
    assert_equal 'unknown key of a redistributed route via', refused('redistribute' => [{ 'prefix' => '10.9.0.0/16', 'via' => 1 }])
  end

  def test_bad_values_are_refused_with_what_is_wrong
    assert_match(/eth1 needs an address/, refused('interfaces' => { 'eth1' => {} }))
    assert_match(/eth1: send :rip3/, refused('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'send' => 'rip3' } }))
    assert_match(/eth1: cost 16 is not 1 to 15/, refused('interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'cost' => 16 } }))
    assert_match(/timer update 0/, refused('timers' => { 'update' => 0 }))
    assert_match(/halfway "yes" is true or false/, refused('halfway' => 'yes'))
    assert_match(/policy "loose"/, refused('policy' => 'loose'))
    assert_match(/metric 16 is not 1 to 15/, refused('redistribute' => [{ 'prefix' => '10.9.0.0/16', 'metric' => 16 }]))
    assert_match(/"10.9" is not a prefix/, refused('redistribute' => [{ 'prefix' => '10.9' }]))
    assert_match(/not a YAML mapping/, refused([1]))
  end

  # ospfd's block; rip.md: rip4rd "refuses a protocol number another
  # daemon uses".
  def test_the_kernel_block
    assert_equal({ install: true, metric: 120, protocol: 189, table: 254 }, config({}).kernel)
    assert_equal({ install: false, metric: 100, protocol: 250, table: 10 },
                 config('kernel' => { 'install' => false, 'metric' => 100, 'protocol' => 250, 'table' => 10 }).kernel)
    assert_equal 'kernel protocol 188 is taken (ospf: FRR)', refused('kernel' => { 'protocol' => 188 })
    assert_equal 'kernel protocol 89 is taken (ospfd)', refused('kernel' => { 'protocol' => 89 })
    assert_equal 'kernel protocol 193 is taken (ldp: ldp4rd, FRR)', refused('kernel' => { 'protocol' => 193 })
    assert_equal 'kernel protocol 4 is taken (static)', refused('kernel' => { 'protocol' => 4 })
    assert_equal 'kernel protocol 256 is not 0 to 255', refused('kernel' => { 'protocol' => 256 })
    assert_equal 'unknown key of kernel flush', refused('kernel' => { 'flush' => true })
  end

  def test_load_reads_yaml_and_says_where_it_failed
    Dir.mktmpdir do |d|
      File.write("#{d}/ok.yml", "interfaces:\n  eth1:\n    address: 10.0.12.1/24\n")
      assert_equal ['eth1'], Daemon::Config.load("#{d}/ok.yml").interfaces.keys
      File.write("#{d}/bad.yml", "interfaces: [\n")
      assert_match(/bad\.yml/, assert_raise(Daemon::Config::Error) { Daemon::Config.load("#{d}/bad.yml") }.message)
      assert_raise(Daemon::Config::Error) { Daemon::Config.load("#{d}/none.yml") }
    end
  end

  def test_the_socket_name
    assert_equal "\0rip4rd", Daemon::Config.socket_path('@rip4rd')
    assert_equal '/run/rip4rd.sock', Daemon::Config.socket_path('/run/rip4rd.sock')
  end
end
