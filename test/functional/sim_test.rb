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
require 'json'
require_relative '../support/sim_pair'

# rip4r-sim's injector against one rip4rd Core, in one process on a
# manual clock (test/support/sim_pair.rb): its neighbor, its routes, its
# faults and its scripts, as the Core sees them. The same over the wire
# is test/interop/sim_test.rb.
class Sim_Test < Test::Unit::TestCase
  include RIP

  ETH1 = { 'eth1' => { 'address' => '10.0.12.1/24' } }.freeze

  def pair(file = {}, timers: { 'update' => 5, 'timeout' => 15, 'garbage' => 10 })
    @p = SimPair.new(core: { 'interfaces' => ETH1, 'timers' => timers }.merge(file))
  end

  def sim = @p.sim

  def test_the_neighbor_and_the_core_learn_each_others_routes
    pair({ 'redistribute' => [{ 'prefix' => '10.9.0.0/16', 'metric' => 2 }] })
    answer = sim.act('neighbor', 'routes' => [{ 'prefix' => '10.5.0.0/16', 'metric' => 3, 'tag' => 7 }, '10.6.0.0/16'],
                                 'timers' => { 'update' => 5 })
    assert_equal 'eth1', answer[:interface]
    @p.advance(6)
    assert_equal [4, '10.0.12.2', 7], @p.core_route('10.5.0.0/16').values_at(:metric, :next_hop, :tag)
    assert_equal 2, @p.core_route('10.6.0.0/16')[:metric]
    mine = sim.status[:neighbor][:routes].find { _1[:prefix] == '10.9.0.0/16' }
    assert_equal [3, '10.0.12.1'], mine.values_at(:metric, :next_hop)
    assert_operator sim.received[:messages], :>=, 1
    assert_operator sim.sent[:neighbor], :>=, 1
    assert_equal %w[neighbor route], sim.events_since({})[:events].map { _1[:kind] }.uniq.sort
  end

  def test_routes_added_changed_and_withdrawn
    pair
    sim.act('neighbor', 'routes' => ['10.5.0.0/16'])
    @p.advance(6)
    a = sim.act('routes', 'add' => [{ 'prefix' => '10.5.0.0/16', 'metric' => 4 }, '10.7.0.0/16'])
    assert_equal %w[10.5.0.0/16 10.7.0.0/16], a[:added]
    @p.advance(6)
    assert_equal [5, 2], [@p.core_route('10.5.0.0/16')[:metric], @p.core_route('10.7.0.0/16')[:metric]]
    sim.act('routes', 'withdraw' => ['10.7.0.0/16'])
    @p.advance(6)
    assert_equal 16, @p.core_route('10.7.0.0/16')[:metric], 'withdrawn at 16, before the 15 s timeout'
    e = assert_raise(Sim::Refused) { sim.act('routes', 'withdraw' => ['10.8.0.0/16']) }
    assert_match(/10.8.0.0\/16 not advertised/, e.message)
  end

  # Every entry sent over IPv4, to a Core set up as the entry says: the
  # Core finds what the entry is named for.
  def test_each_fault_is_found_by_the_core
    Fault.catalog.each do |e|
      next if e[:ripng]

      ctx = e[:context]
      iface = { 'address' => '10.0.12.1/24' }
      iface['receive'] = ctx[:receive].to_s if ctx[:receive]
      iface['password'] = ctx[:password] if ctx[:auth] == :password
      iface['keys'] = Fault.keys(e[:name]) if ctx[:auth] == :crypto
      pair({ 'interfaces' => { 'eth1' => iface } })
      body = { 'case' => e[:name].to_s }
      body['to'] = SimPair::CORE if ctx[:source] == :receiver
      answer = sim.act('fault', body)
      assert_equal [e[:name], e[:action]], answer.values_at(:finding, :action), e[:name]
      @p.advance(0.01)
      found = @p.core_events(:finding).map { _1[:data][:finding] }
      assert_equal [e[:name]], found, e[:name]
      assert_equal({ e[:name] => 1 }, sim.sent[:fault])
    end
  end

  KEYS = { '1' => { 'algorithm' => 'sha256', 'key' => 'shared' } }.freeze

  def keyed_pair
    pair({ 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1/24', 'keys' => KEYS } },
           'redistribute' => [{ 'prefix' => '10.9.0.0/16', 'metric' => 2 }] })
  end

  # The neighbor with keys signs what it sends, and takes what the Core
  # signs: routes both ways, nothing found.
  def test_a_neighbor_with_keys
    keyed_pair
    answer = sim.act('neighbor', 'routes' => ['10.5.0.0/16'], 'keys' => KEYS, 'timers' => { 'update' => 5 })
    assert_equal [:crypto, [{ key_id: 1, algorithm: :sha256 }]], [answer[:auth], answer[:keys]]
    @p.advance(6)
    assert_equal 2, @p.core_route('10.5.0.0/16')&.dig(:metric)
    assert_equal 3, sim.status[:neighbor][:routes].find { _1[:prefix] == '10.9.0.0/16' }&.dig(:metric)
    assert_empty @p.core_events(:finding)
    assert_not_include JSON.generate([sim.status, sim.events_since({})]), 'shared'
    e = assert_raise(Sim::Refused) { pair; sim.act('neighbor', 'keys' => { '1' => { 'algorithm' => 'md4', 'key' => 'k' } }) }
    assert_match(/key 1: algorithm/, e.message)
  end

  # poison with keys: the poisoned message is signed again, so the Core
  # takes metric 16 and finds nothing.
  def test_poison_with_keys
    keyed_pair
    sim.act('neighbor', 'routes' => ['10.5.0.0/16'], 'keys' => KEYS, 'timers' => { 'update' => 5 })
    @p.advance(6)
    sim.act('behave', 'name' => 'poison', 'after' => 0.5)
    @p.advance(7)
    assert_equal 16, @p.core_route('10.5.0.0/16')[:metric]
    assert_empty @p.core_events(:finding)
  end

  # send with sign: a message from fields signed with the key given; a
  # wrong key is the Core's auth_failed.
  def test_send_signed
    keyed_pair
    body = { 'entries' => [{ 'prefix' => '10.6.0.0/16', 'metric' => 1 }], 'to' => SimPair::CORE }
    sim.act('send', body.merge('sign' => { 'key_id' => 1, 'algorithm' => 'sha256', 'key' => 'shared', 'sequence' => 3 }))
    @p.advance(0.01)
    assert_equal 2, @p.core_route('10.6.0.0/16')[:metric]
    sim.act('send', body.merge('sign' => { 'key_id' => 1, 'algorithm' => 'sha256', 'key' => 'wrong', 'sequence' => 4 }))
    @p.advance(0.01)
    assert_equal ['auth_failed'], @p.core_events(:finding).map { _1[:data][:finding].to_s }
    e = assert_raise(Sim::Refused) { sim.act('send', body.merge('sign' => {}, 'auth' => {})) }
    assert_match(/auth or sign/, e.message)
  end

  def test_a_fault_is_sent_from_where_its_entry_says
    pair
    sim.act('fault', 'case' => 'not_from_rip_port')
    sim.act('fault', 'case' => 'source_not_connected')
    sim.act('fault', 'case' => 'bad_metric')
    assert_equal [[nil, 1520], ['10.9.9.2', 520], [nil, 520]], @p.wire.crafted.map { _1.values_at(:source, :source_port) }
    assert_equal ['224.0.0.9'], @p.wire.crafted.map { _1[:to] }.uniq
    a = sim.act('fault', 'case' => 'auth_failed')
    assert_equal({ auth: :password, password: 'secret' }, a[:receiver], 'what the receiver must be set to')
    assert_match(/discarded/, a[:expect])
  end

  def test_faults_it_cannot_send
    pair
    e = assert_raise(Sim::Refused) { sim.act('fault', 'case' => 'hop_limit_not_255') }
    assert_match(/RIPng.*step 9/, e.message)
    e = assert_raise(Sim::Refused) { sim.act('fault', 'case' => 'source_is_own') }
    assert_match(/give to/, e.message)
    e = assert_raise(Sim::Refused) { sim.act('fault', 'case' => 'nothing') }
    assert_match(/one of version_zero/, e.message)
    assert_empty @p.wire.crafted
  end

  # silent and poison started with the neighbor, and on a running one;
  # then the script stopped, and the routes back.
  def test_poison_from_behave_and_back
    pair
    sim.act('neighbor', 'routes' => ['10.5.0.0/16'], 'timers' => { 'update' => 5 })
    @p.advance(6)
    assert_equal 2, @p.core_route('10.5.0.0/16')[:metric]
    a = sim.act('behave', 'name' => 'poison', 'after' => 0, 'period' => 2)
    assert_equal :poison, a[:behaviour]
    assert_raise(Sim::Busy) { sim.act('behave', 'name' => 'silent') }
    @p.advance(1)
    assert_equal 16, @p.core_route('10.5.0.0/16')[:metric], 'poisoned at once'
    assert_equal({ stopped: 'script', behaviour: :poison }, sim.act('stop', 'script' => true))
    @p.advance(6)
    assert_equal 2, @p.core_route('10.5.0.0/16')[:metric], 'back with the next update'
  end

  def test_silent_from_the_start_lets_the_routes_time_out
    pair
    sim.act('neighbor', 'routes' => ['10.5.0.0/16'], 'behaviour' => 'silent', 'after' => 7,
                        'timers' => { 'update' => 5 })
    @p.advance(6)
    assert_equal 2, @p.core_route('10.5.0.0/16')[:metric]
    @p.advance(20)
    assert_equal 16, @p.core_route('10.5.0.0/16')[:metric], 'timed out after 15 s'
    assert_equal :silent, sim.status[:neighbor][:behaviour]
  end

  def test_stopping_the_neighbor_lets_its_routes_time_out
    pair
    sim.act('neighbor', 'routes' => ['10.5.0.0/16'], 'timers' => { 'update' => 5 })
    @p.advance(6)
    sent = sim.sent[:neighbor]
    assert_equal({ stopped: 'neighbor', interface: 'eth1' }, sim.act('stop', {}))
    @p.advance(20)
    assert_equal sent, sim.sent[:neighbor], 'nothing more sent'
    assert_equal 16, @p.core_route('10.5.0.0/16')[:metric]
    assert_nil sim.status[:neighbor]
    sim.act('neighbor', 'routes' => ['10.5.0.0/16'])
    @p.advance(2)
    assert_equal 2, @p.core_route('10.5.0.0/16')[:metric], 'a new neighbor'
  end

  def test_a_send_of_any_field
    pair
    a = sim.act('send', 'command' => 'response', 'version' => 2,
                        'entries' => [{ 'prefix' => '10.5.0.0/16', 'metric' => 3, 'next_hop' => '10.0.12.9' }])
    assert_equal({ sent: 1, to: '224.0.0.9', port: 520, octets: 24, source: '10.0.12.2', source_port: 520 }, a)
    @p.advance(0.01)
    assert_equal [4, '10.0.12.9'], @p.core_route('10.5.0.0/16').values_at(:metric, :next_hop)
    sim.act('send', 'octets' => Fault.wire(:bad_metric).unpack1('H*'), 'to' => '10.0.12.1', 'ttl' => 3)
    @p.advance(0.01)
    assert_equal [:bad_metric], @p.core_events(:finding).map { _1[:data][:finding] }.uniq
    assert_equal ['10.0.12.1', 3], @p.wire.crafted.last.values_at(:to, :ttl)
  end

  def test_refused_requests
    pair
    {
      ['send', { 'colour' => 1 }] => /send takes .*; not colour/,
      ['send', { 'octets' => 'abc' }] => /even number of hex digits/,
      ['send', { 'to' => '10.0.0.0/8' }] => /not an IPv4 address/,
      ['send', { 'ttl' => 0 }] => /ttl: 0 is not a whole number in 1..255/,
      ['send', { 'entries' => [{ 'prefix' => '10.5.0.0/16', 'metric' => 'x' }] }] => /metric/,
      ['behave', { 'name' => 'poison' }] => /no neighbor/,
      ['routes', { 'add' => ['10.5.0.0/16'] }] => /no neighbor/,
      ['neighbor', { 'behaviour' => 'chatty' }] => /behaviour "chatty": one of silent/,
      ['neighbor', { 'routes' => ['10.5.0.0/16'], 'timers' => { 'hold' => 1 } }] => /timers takes update, timeout, garbage/,
      ['neighbor', { 'routes' => [{ 'prefix' => '10.5.0.0/16', 'metric' => 16 }] }] => /metric: 16 is not a whole number in 1..15/,
      ['neighbor', { 'split_horizon' => 'sometimes' }] => /split_horizon/,
      ['dance', {}] => /unknown action dance/
    }.each do |(action, body), message|
      e = assert_raise(Sim::Refused, action) { sim.act(action, body) }
      assert_match(message, e.message)
    end
    sim.act('neighbor', {})
    assert_raise(Sim::Busy) { sim.act('neighbor', {}) }
    e = assert_raise(Sim::Refused) { sim.act('behave', 'name' => 'no_split_horizon') }
    assert_match(/start it with POST \/api\/neighbor/, e.message)
  end

  def test_the_catalog_says_what_it_sends
    pair
    c = sim.catalog
    assert_equal Fault.names, c[:faults].map { _1[:name] }
    assert_equal Behaviour::SCRIPTS.keys, c[:behaviours].map { _1[:name] }
    seq = c[:faults].find { _1[:name] == :seq_decreasing }
    assert_equal 'a digest it takes as good', seq[:context][:verify]
    assert_equal %i[source_not_link_local hop_limit_not_255 bad_prefix_length next_hop_not_link_local],
                 c[:faults].reject { _1[:sent] }.map { _1[:name] }
    JSON.generate(c)
  end
end
