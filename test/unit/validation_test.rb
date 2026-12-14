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
require 'rip/validation'

# One test per rule, named for it (CLAUDE.md, "Conventions"). Each shows
# the finding on a message that breaks the rule, and none on one that
# keeps it.
class Validation_Test < Test::Unit::TestCase
  include RIP
  V = Validation

  NET = { port: 520, source: '10.0.0.2', connected: ['10.0.0.0/24'], own: ['10.0.0.1'] }.freeze

  def names(message, **ctx)
    V.check(message, **ctx).map(&:name)
  end

  def response(**h)
    Message.new({ command: :response, version: 2, entries: [{ prefix: '10.1.0.0/16', metric: 1 }] }.merge(h))
  end

  def ng_response(entries = [{ prefix: '2001:db8::/48', metric: 1 }], **h)
    Message::Ng.new({ command: :response, entries: entries }.merge(h))
  end

  def ng_ctx
    { port: 521, source: 'fe80::2', hop_limit: 255, multicast: true }
  end

  def test_every_rule_has_a_test
    missing = V::RULES.keys.reject { self.class.method_defined?("test_#{_1}") }
    assert_empty missing
  end

  def test_a_good_response_has_no_finding
    assert_empty names(response, **NET, auth: nil)
    assert_empty names(ng_response, **ng_ctx)
  end

  def test_version_zero
    assert_include names(Message.new(command: :response, version: 0)), :version_zero
    assert_not_include names(response), :version_zero
  end

  def test_v1_mbz_nonzero
    assert_include names(Message.new(command: :response, version: 1, must_be_zero: 1)), :v1_mbz_nonzero
    m = Message.new(command: :response, version: 1, entries: [{ address: '10.1.0.0', must_be_zero: [0, 0, 1] }])
    assert_include names(m), :v1_mbz_nonzero
    assert_empty names(Message.new(command: :response, version: 1, entries: [{ address: '10.1.0.0' }]))
  end

  def test_mbz_nonzero
    f = V.check(response(must_be_zero: 1)).find { _1.name == :mbz_nonzero }
    assert_equal :accept, f.action
    assert_equal :accept, V.action(f, :strict)
    assert_include names(response(auth: { type: :crypto, reserved: [0, 1] })), :mbz_nonzero
    assert_include names(ng_response(must_be_zero: 1)), :mbz_nonzero
    assert_include names(ng_response([{ next_hop: '::', must_be_zero: [1, 0] }])), :mbz_nonzero
    assert_false V.discard?(V.check(response(must_be_zero: 1)))
  end

  def test_version_refused
    v1 = Message.new(command: :response, version: 1)
    assert_include names(v1, receive: :rip2), :version_refused
    assert_include names(response, receive: :rip1), :version_refused
    assert_include names(response, receive: :none), :version_refused
    assert_empty names(v1, receive: :rip1)
    assert_empty names(response, receive: :both)
  end

  def test_unknown_command
    f = V.check(Message.new(command: 9)).find { _1.name == :unknown_command }
    assert_equal :record, f.action
    assert_include names(Message::Ng.new(command: 3)), :unknown_command
    assert_empty names(Message.new(command: :request))
  end

  def test_too_many_entries
    many = response(entries: Array.new(26) { { prefix: "10.#{_1}.0.0/16" } })
    f = V.check(many).find { _1.name == :too_many_entries }
    assert_equal :record, V.action(f, :rfc)
    assert_equal :record, V.action(f, :lenient)
    assert_equal :discard, V.action(f, :strict)
    # 24 entries and the authentication entry are 25 (RFC 2453 4.1).
    with_auth = response(auth: { type: :password }, entries: Array.new(25) { { prefix: "10.#{_1}.0.0/16" } })
    assert_include names(with_auth), :too_many_entries
    assert_not_include names(response(entries: Array.new(25) { { prefix: "10.#{_1}.0.0/16" } })), :too_many_entries
  end

  def test_auth_unexpected
    assert_include names(response(auth: { type: :password, password: 'x' }), auth: nil), :auth_unexpected
    assert_empty names(response, auth: nil)
    assert_empty names(Message.new(command: :response, version: 1), auth: nil)
  end

  def test_auth_missing
    assert_include names(response, auth: :password, password: 'x'), :auth_missing
    # RFC 2453 5.2: RIP-1 "should be ignored" when authentication is in use.
    assert_include names(Message.new(command: :response, version: 1), auth: :crypto), :auth_missing
  end

  def test_auth_failed
    assert_include names(response(auth: { type: :password, password: 'x' }), auth: :password, password: 'y'), :auth_failed
    assert_empty names(response(auth: { type: :password, password: 'y' }), auth: :password, password: 'y')
    assert_include names(response(auth: { type: :password }), auth: :crypto), :auth_failed
    crypto = response(auth: { type: :crypto, key_id: 1, digest: 'd' })
    assert_include names(crypto, auth: :crypto, verify: ->(_) { false }), :auth_failed
    assert_empty names(crypto, auth: :crypto, verify: ->(_) { true })
    assert_include names(crypto, auth: :password), :auth_failed
  end

  def test_key_id_unknown
    crypto = response(auth: { type: :crypto, key_id: 3 })
    assert_equal [:key_id_unknown], names(crypto, auth: :crypto, key_ids: [1, 2], verify: ->(_) { false })
    assert_empty names(crypto, auth: :crypto, key_ids: [3])
  end

  # RFC 4822 2.3.2 (6), the three cases of rip.md: after lost
  # connectivity, zero accepted, a lower number refused, a higher one
  # accepted; and with the sender's routes live, any lower one refused.
  def test_seq_decreasing
    at = ->(n) { response(auth: { type: :crypto, key_id: 1, sequence: n }) }
    last = { 1 => 100 }
    assert_include names(at[99], auth: :crypto, last_sequence: last), :seq_decreasing
    assert_include names(at[0], auth: :crypto, last_sequence: last), :seq_decreasing
    assert_empty names(at[100], auth: :crypto, last_sequence: last)
    assert_empty names(at[0], auth: :crypto, last_sequence: last, lost: true)
    assert_include names(at[50], auth: :crypto, last_sequence: last, lost: true), :seq_decreasing
    assert_empty names(at[101], auth: :crypto, last_sequence: last, lost: true)
    # By Key ID: another key's lower numbers are its own.
    assert_empty names(response(auth: { type: :crypto, key_id: 2, sequence: 1 }), auth: :crypto, last_sequence: last)
    assert_empty names(at[1], auth: :crypto, last_sequence: ->(_) {})
  end

  def test_not_from_rip_port
    assert_include names(response, port: 1024), :not_from_rip_port
    assert_include names(ng_response, port: 520), :not_from_rip_port
    # A request may come from any port (RFC 2453 3.9.1).
    assert_empty names(Message.new(command: :request), port: 1024)
  end

  def test_source_not_connected
    assert_include names(response, **NET, source: '10.9.0.2'), :source_not_connected
    assert_empty names(response, **NET)
  end

  def test_source_not_link_local
    assert_include names(ng_response, **ng_ctx, source: '2001:db8::2'), :source_not_link_local
  end

  def test_source_is_own
    assert_include names(response, **NET, source: '10.0.0.1'), :source_is_own
    assert_include names(ng_response, **ng_ctx, own: ['fe80::2']), :source_is_own
  end

  def test_hop_limit_not_255
    assert_include names(ng_response, **ng_ctx, hop_limit: 254), :hop_limit_not_255
    # A response to a query, unicast or from another port, is not checked.
    assert_empty names(ng_response, **ng_ctx, hop_limit: 64, multicast: false)
    assert_not_include names(ng_response, **ng_ctx, hop_limit: 64, port: 1024), :hop_limit_not_255
  end

  def test_unknown_afi
    f = V.check(response(entries: [{ prefix: '10.1.0.0/16', metric: 1 }, { afi: 0xffff }])).find { _1.name == :unknown_afi }
    assert_equal [:ignore_entry, 1], [f.action, f.entry]
    assert_include names(Message.new(command: :response, version: 1, entries: [{ afi: 0, metric: 1 }])), :unknown_afi
  end

  def test_bad_destination
    %w[127.0.0.1/32 0.1.0.0/16 224.0.0.9/32 240.0.0.0/8 255.255.255.255/32].each do |p|
      assert_include names(response(entries: [{ prefix: p, metric: 1 }])), :bad_destination, p
    end
    assert_empty names(response(entries: [{ prefix: '0.0.0.0/0', metric: 1 }]))
    assert_include names(ng_response([{ prefix: 'ff02::9/128', metric: 1 }])), :bad_destination
    assert_include names(ng_response([{ prefix: 'fe80::/64', metric: 1 }])), :bad_destination
    assert_empty names(ng_response([{ prefix: '::/0', metric: 1 }]))
  end

  def test_bad_prefix_length
    assert_include names(ng_response([{ prefix: '2001:db8::/129', metric: 1 }])), :bad_prefix_length
    assert_empty names(ng_response([{ prefix: '2001:db8::/128', metric: 1 }]))
  end

  def test_bad_metric
    [0, 17, 0xffff_ffff].each { assert_include names(response(entries: [{ prefix: '10.1.0.0/16', metric: _1 }])), :bad_metric }
    assert_empty names(response(entries: [{ prefix: '10.1.0.0/16', metric: 16 }]))
    assert_include names(ng_response([{ prefix: '2001:db8::/48', metric: 0 }])), :bad_metric
    f = V.check(response(entries: [{ prefix: '10.1.0.0/16', metric: 17 }])).first
    assert_false V.discard?([f], :strict)
  end

  def test_next_hop_not_connected
    m = response(entries: [{ prefix: '10.1.0.0/16', metric: 1, next_hop: '10.9.0.3' }])
    f = V.check(m, **NET).find { _1.name == :next_hop_not_connected }
    assert_equal :use_sender, f.action
    assert_empty names(response(entries: [{ prefix: '10.1.0.0/16', metric: 1, next_hop: '10.0.0.3' }]), **NET)
  end

  def test_next_hop_not_link_local
    assert_include names(ng_response([{ next_hop: '2001:db8::1' }])), :next_hop_not_link_local
    assert_empty names(ng_response([{ next_hop: 'fe80::1' }, { next_hop: '::' }]))
  end

  def test_policies
    f = V.finding(:bad_metric, 'x', entry: 0)
    V::POLICIES.each { assert_equal :ignore_entry, V.action(f, _1) }
    assert_raise(ArgumentError) { V.action(f, :raw) }
    assert V.discard?(V.check(Message.new(command: :response, version: 0)))
  end

  # Every finding's reason names its section.
  def test_reasons_cite_their_section
    f = V.finding(:auth_failed, 'the password differs')
    assert_match(/RFC 2453 5.2, RFC 4822 2.3.2/, f.reason)
    assert_match(/\Aauth_failed: /, f.to_s)
  end
end
