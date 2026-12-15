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
require 'rip4r'
require_relative '../support/pcap'

# RFC 4822's digests and security associations. Keyed MD5 against FRR
# 10.7.1's recordings; HMAC-SHA against FIPS 198 computed here by hand,
# and against fixtures of our own, recorded as unverified (rip.md,
# step 6).
class SecurityAssociation_Test < Test::Unit::TestCase
  include RIP

  FIXTURES = File.expand_path('../fixtures', __dir__)
  T = Time.utc(2026, 12, 15, 12)

  def frr(name)
    Pcap.datagrams(File.join(FIXTURES, "frr-#{name}.pcap")).map(&:payload).select { Message.new(_1).auth }
  end

  def sa(**o)
    SecurityAssociation.new(key_id: 1, algorithm: :md5, key: 'secret', **o)
  end

  def message
    Message.new(command: :response, entries: [{ prefix: '10.1.0.0/16', metric: 1 }])
  end

  # FRR's ripd with "key-string secret": Key ID 1 with its default Auth
  # Data Length of 20, and Key ID 7 with "auth-length rfc", 16.
  def test_frr_keyed_md5_verifies_with_its_key_and_no_other
    { 'md5' => 1, 'md5rfc' => 7 }.each do |name, id|
      packets = frr(name)
      assert_operator packets.size, :>=, 4, name
      packets.each do |o|
        assert_true sa(key_id: id).verify(o), name
        assert_false sa(key_id: id, key: 'secreT').verify(o), name
        assert_false sa(key_id: id, algorithm: :sha1).verify(o), name
        changed = o.dup
        changed.setbyte(30, changed.getbyte(30) ^ 1)
        assert_false sa(key_id: id).verify(changed), "#{name}: an entry changed"
        assert_false sa(key_id: id).verify(o.byteslice(0, o.bytesize - 1)), "#{name}: the digest cut short"
      end
    end
  end

  # Signing FRR's message again, with its Key ID and sequence number,
  # gives FRR's octets back: the same digest, the same lengths.
  def test_signing_gives_frrs_octets
    frr('md5rfc').each do |o|
      m = Message.new(o)
      assert_equal Codec.hex(o), Codec.hex(sa(key_id: 7).sign(m, sequence: m.auth.sequence))
    end
  end

  # FRR's default Auth Data Length is 20 for a 16 octet digest; signing
  # sends RFC 4822's 16. The field is in the packet hashed, so the two
  # digests differ, and each verifies.
  def test_frrs_auth_data_length_20_and_ours
    o = frr('md5').first
    m = Message.new(o)
    assert_equal 20, m.auth.auth_data_length
    ours = sa.sign(m, sequence: m.auth.sequence)
    assert_equal 16, Message.new(ours).auth.auth_data_length
    refute_equal o.byteslice(-16, 16), ours.byteslice(-16, 16)
    assert_true sa.verify(o)
    assert_true sa.verify(ours)
  end

  def test_each_algorithm_signs_and_verifies
    SecurityAssociation::ALGORITHMS.each do |name, (_, length)|
      a = SecurityAssociation.new(key_id: 4, algorithm: name, key: name == :md5 ? 'k' * 16 : 'k' * 70)
      o = a.sign(message, sequence: 9)
      m = Message.new(o)
      assert_equal [4, 9, length], [m.auth.key_id, m.auth.sequence, m.auth.auth_data_length], name
      assert_equal 4 + 20 + 20, o.byteslice(8, 2).unpack1('n'), name
      assert_equal 'ffff0001', Codec.hex(o.byteslice(44, 4)), name
      assert_equal 48 + length, o.bytesize, name
      assert_equal ['10.1.0.0/16'], m.entries.map(&:prefix), name
      assert_true a.verify(o), name
      assert_false SecurityAssociation.new(key_id: 4, algorithm: name, key: 'other').verify(o), name
    end
  end

  # A message's own authentication entry, a password here, is replaced.
  def test_sign_replaces_the_authentication
    m = Message.new(command: :response, auth: { type: :password, password: 'x' }, entries: [{ prefix: '10.1.0.0/16' }])
    assert_equal :crypto, Message.new(sa.sign(m, sequence: 1)).auth.type
  end

  # HMAC as FIPS 198 writes it, with RFC 4822 2.5's Ko: the key padded
  # to L octets, or hashed when longer than L. Keys shorter than L, of
  # L, between L and the block size B, and longer than B.
  def test_hmac_as_rfc_4822_2_5_writes_it
    { sha1: [::Digest::SHA1, 20, 64], sha256: [::Digest::SHA256, 32, 64], sha384: [::Digest::SHA384, 48, 128],
      sha512: [::Digest::SHA512, 64, 128] }.each do |name, (h, l, b)|
      [5, l, l + 5, b + 5].each do |size|
        key = 'k'.b * size
        a = SecurityAssociation.new(key_id: 1, algorithm: name, key: key)
        packet = Message.new(command: :response, entries: [{ prefix: '10.1.0.0/16', metric: 1 }],
                             auth: { type: :crypto, key_id: 1, digest: ([0x878FE1F3].pack('N') * (l / 4)) }).encode
        ko = (size > l ? h.digest(key) : key.ljust(l, "\x00")).ljust(b, "\x00")
        inner = h.digest(ko.bytes.map { _1 ^ 0x36 }.pack('C*') + packet)
        want = h.digest(ko.bytes.map { _1 ^ 0x5c }.pack('C*') + inner)
        assert_equal Codec.hex(want), Codec.hex(a.digest(packet)), "#{name}, a key of #{size}"
        next unless size > l && size <= b

        # Here 4822's Ko differs from HMAC's own rule, which would not hash.
        refute_equal want, OpenSSL::HMAC.digest(name.to_s.upcase, key, packet), "#{name}, a key of #{size}"
      end
    end
  end

  # Our own fixtures, one per algorithm: signing gives them again, and
  # each verifies. Recorded as unverified: no peer we have speaks
  # HMAC-SHA.
  def test_our_fixtures
    j = JSON.parse(File.read(File.join(FIXTURES, 'rip4r-hmac.json')), symbolize_names: true)
    assert_match(/unverified/, j[:note])
    m = Message.new(j[:message].merge(command: :response))
    assert_equal SecurityAssociation::ALGORITHMS.keys, j[:cases].map { _1[:algorithm].to_sym }
    j[:cases].each do |c|
      a = SecurityAssociation.new(key_id: c[:key_id], algorithm: c[:algorithm], key: c[:key])
      octets = [c[:octets]].pack('H*')
      assert_equal c[:octets], Codec.hex(a.sign(m, sequence: j[:sequence])), c[:algorithm]
      assert_true a.verify(octets), c[:algorithm]
      assert_equal Codec.hex(octets), Codec.hex(Message.new(octets).encode), c[:algorithm]
    end
  end

  def test_what_is_refused
    assert_raise_message(/16 octets at most/) { sa(key: 'k' * 17) }
    assert_raise_message(/one of md5, sha1/) { sa(algorithm: :sha3) }
    assert_raise_message(/empty key/) { sa(key: '') }
    assert_raise_message(/Key ID/) { sa(key_id: 256) }
    assert_raise_message(/send_until is before/) { sa(send_from: T, send_until: T - 1) }
    assert_raise_message(/not a Time/) { sa(accept_until: '2026-12-15') }
    assert_raise_message(/Key ID 1 more than once/) { KeyChain.new([sa, sa]) }
    assert_raise_message(/needs a security association/) { KeyChain.new([]) }
  end

  # The key is never shown (4822 2.2).
  def test_the_key_is_never_shown
    a = sa(key: 'topsecret', send_until: T)
    refute_match(/topsecret/, a.inspect)
    refute_match(/topsecret/, a.to_hash.to_s)
    assert_equal({ key_id: 1, algorithm: :md5, send_until: '2026-12-15T12:00:00Z' }, a.to_hash)
  end

  def test_lifetimes
    a = sa(send_from: T, send_until: T + 60, accept_from: T - 60)
    assert_equal [false, true, true, false], [T - 1, T, T + 59, T + 60].map { a.sends?(_1) }
    assert_equal [false, true, true], [T - 61, T - 60, T + 1000].map { a.accepts?(_1) }
  end

  # 3.2: a new key takes over sending when its lifetime begins, while the
  # old one is still accepted until its own ends.
  def test_rollover_with_overlapping_lifetimes
    old = sa(key_id: 1, send_until: T + 60, accept_until: T + 120)
    new = sa(key_id: 2, send_from: T + 30, accept_from: T)
    chain = KeyChain.new([old, new])
    assert_equal [old, false], chain.for_send(T)
    assert_equal [new, false], chain.for_send(T + 30)
    assert_equal [new, false], chain.for_send(T + 90)
    assert_equal [[1, 2], [1, 2], [2]], [T, T + 90, T + 120].map { chain.key_ids(_1) }
    assert_same old, chain.for_receive(1, T + 90)
    assert_nil chain.for_receive(1, T + 120)
  end

  # Receiving uses the Key ID's association only: another that would
  # verify the message is not tried (3.2).
  def test_the_key_id_picks_the_association
    chain = KeyChain.new([sa(key_id: 1, key: 'one'), sa(key_id: 2, key: 'two')])
    o = sa(key_id: 1, key: 'two').sign(message, sequence: 1)
    a = chain.for_receive(Message.new(o).auth.key_id, T)
    assert_equal 1, a.key_id
    assert_false a.verify(o)
    assert_nil chain.for_receive(3, T)
  end

  # 5.1 (2): when the last association expires, it is used still, and
  # the caller is told, to log a security event.
  def test_the_last_association_past_its_lifetime
    a = sa(key_id: 1, send_until: T, accept_until: T)
    b = sa(key_id: 2, send_until: T + 10, accept_until: T + 10)
    chain = KeyChain.new([a, b])
    assert_equal [b, false], chain.for_send(T)
    assert_equal [b, true], chain.for_send(T + 10)
    assert_same b, chain.for_receive(2, T + 10)
    assert_nil chain.for_receive(1, T + 10)
    assert_equal [2], chain.key_ids(T + 10)
    assert_nil KeyChain.new([sa(send_from: T)]).for_send(T - 1)
  end

  def test_a_chain_of_hashes
    chain = KeyChain.new([{ key_id: 3, algorithm: :sha256, key: 'k' }])
    assert_equal [{ key_id: 3, algorithm: :sha256 }], chain.to_hash
    assert_equal 3, chain.first.key_id
  end
end
