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

require 'digest'
require 'time'
require 'openssl'
require 'rip/codec'
require 'rip/auth'
require 'rip/message'

module RIP
  # A RIPv2 Security Association (RFC 4822 2.2): a Key ID, an
  # algorithm, a key, and when it may be used to send and to accept.
  # It signs a message and verifies one; it holds no sequence number, the
  # Router keeps those.
  #
  #   sa = SecurityAssociation.new(key_id: 1, algorithm: :md5, key: 'secret')
  #   octets = sa.sign(message, sequence: 7)   # the message, its digest in
  #   sa.verify(octets)                        # => true
  #
  # The algorithms are RFC 4822 4's: keyed MD5 and HMAC-SHA1, which MUST
  # be implemented, and HMAC-SHA-256, -384 and -512, which SHOULD.
  # Lifetimes are Times, nil for no limit.
  class SecurityAssociation
    # name => [the hash, L: its digest size in octets, the section].
    ALGORITHMS = {
      md5: ['MD5', 16, '2.4'],
      sha1: ['SHA1', 20, '2.5'],
      sha256: ['SHA256', 32, '2.5'],
      sha384: ['SHA384', 48, '2.5'],
      sha512: ['SHA512', 64, '2.5']
    }.freeze
    # "The RIPv2 Authentication Key is always 16 octets when Keyed-MD5 is
    # in use" (2.4): a shorter one is padded with zeros, as FRR 10.7.1's
    # ripd pads "secret" (test/fixtures/frr-md5.pcap).
    MD5_KEY = 16
    # 2.5: "Apad is the hexadecimal value 0x878FE1F3 repeated (L/4) times."
    APAD = [0x878FE1F3].pack('N').b.freeze

    attr_reader :key_id, :algorithm, :send_from, :send_until, :accept_from, :accept_until

    def initialize(key_id:, algorithm:, key:, send_from: nil, send_until: nil, accept_from: nil, accept_until: nil)
      @key_id = Codec.int('Key ID', key_id, Codec::U8)
      @algorithm = algorithm.to_sym
      raise ArgumentError, "algorithm #{algorithm.inspect}: one of #{ALGORITHMS.keys.join(', ')}" unless ALGORITHMS.key?(@algorithm)

      @key = Codec.binary(key).dup.freeze
      raise ArgumentError, "Key ID #{@key_id}: an empty key" if @key.empty?
      if @algorithm == :md5 && @key.bytesize > MD5_KEY
        raise ArgumentError, "Key ID #{@key_id}: a keyed MD5 key is #{MD5_KEY} octets at most, got #{@key.bytesize}"
      end

      @send_from, @send_until = lifetime('send', send_from, send_until)
      @accept_from, @accept_until = lifetime('accept', accept_from, accept_until)
    end

    # L, the digest's size, the Authentication Data Length sent.
    def length
      ALGORITHMS[@algorithm][1]
    end

    def sends?(at)
      within?(at, @send_from, @send_until)
    end

    def accepts?(at)
      within?(at, @accept_from, @accept_until)
    end

    # The message as octets, with this association's Key ID, the
    # sequence number and its digest (2.3.1). Its Packet Length and
    # Authentication Data Length are worked out; a message's own
    # authentication entry is replaced.
    def sign(message, sequence:)
      h = Message.new(message).to_hash
      h[:auth] = { type: :crypto, key_id: @key_id, sequence: sequence, digest: filler }
      octets = Message.new(h).encode
      octets.byteslice(0, octets.bytesize - length) << digest(octets)
    end

    # Whether octets carry this association's digest (2.3.2 (3) to (5)):
    # computed over the message up to its trailer's 0xFFFF 0x0001, with
    # the Authentication Data set aside. The Key ID is not checked here:
    # the receiver chose this association by it.
    def verify(octets)
      octets = Codec.binary(octets)
      return false if octets.bytesize < Codec::HEADER + Codec::ENTRY + 4

      data_at = octets.byteslice(8, 2).unpack1('n') + 4
      data = octets.byteslice(data_at..)
      return false unless data && data.bytesize == length
      return false unless octets.byteslice(data_at - 4, 4) == Auth::Crypto::TRAILER

      OpenSSL.fixed_length_secure_compare(digest(octets.byteslice(0, data_at) << filler), data)
    end

    # The digest of octets whose Authentication Data holds the filler:
    # keyed MD5 over the packet and the key in its place (2.4), or HMAC
    # over the packet with Apad there (2.5).
    def digest(octets)
      return ::Digest::MD5.digest(octets) if @algorithm == :md5

      OpenSSL::HMAC.digest(hash_name, ko, octets)
    end

    # What fills the Authentication Data while the digest is computed.
    def filler
      @algorithm == :md5 ? @key.ljust(MD5_KEY, "\x00".b) : APAD * (length / 4)
    end

    # The key is never shown (2.2: it "MUST NOT ever be sent over the
    # network in cleartext").
    def to_hash
      h = { key_id: @key_id, algorithm: @algorithm }
      { send_from: @send_from, send_until: @send_until, accept_from: @accept_from,
        accept_until: @accept_until }.each { |k, v| h[k] = v.getutc.iso8601 if v }
      h
    end

    def inspect
      "#<#{self.class.name} key_id=#{@key_id} #{@algorithm}>"
    end
    alias to_s inspect

    private

    def hash_name
      ALGORITHMS[@algorithm][0]
    end

    # 2.5 (1): Ko is always L octets: the key, hashed when longer, padded
    # with zeros when shorter. Not HMAC's own rule, which hashes a key
    # only when longer than the block, B.
    def ko
      @ko ||= if @key.bytesize > length
                OpenSSL::Digest.digest(hash_name, @key)
              else
                @key.ljust(length, "\x00".b)
              end
    end

    def lifetime(what, from, to)
      raise ArgumentError, "#{what}_from #{from.inspect} is not a Time" unless from.nil? || from.is_a?(Time)
      raise ArgumentError, "#{what}_until #{to.inspect} is not a Time" unless to.nil? || to.is_a?(Time)
      raise ArgumentError, "Key ID #{@key_id}: #{what}_until is before #{what}_from" if from && to && to < from

      [from, to]
    end

    def within?(at, from, to)
      (from.nil? || at >= from) && (to.nil? || at < to)
    end
  end

  # An interface's security associations, at least two at once for key
  # rollover (RFC 4822 2.2, 3.1), each its own Key ID.
  #
  #   chain = KeyChain.new([old, new])
  #   chain.for_send(Time.now)          # => [the association, expired]
  #   chain.for_receive(7, Time.now)    # => the association of Key ID 7, or nil
  class KeyChain
    include Enumerable

    attr_reader :associations

    def initialize(associations)
      @associations = Array(associations).map do |a|
        a.is_a?(SecurityAssociation) ? a : SecurityAssociation.new(**a)
      end
      raise ArgumentError, 'a key chain needs a security association' if @associations.empty?

      ids = @associations.map(&:key_id)
      dup = ids.select { ids.count(_1) > 1 }.uniq
      raise ArgumentError, "Key ID #{dup.join(', ')} more than once" unless dup.empty?
    end

    def each(&) = @associations.each(&)

    # What a file or an API body gives: a mapping of Key IDs, each a
    # mapping of these, the lifetimes as ISO 8601 times with their zone.
    FIELDS = %w[algorithm key send_from send_until accept_from accept_until].freeze
    LIFETIMES = %w[send_from send_until accept_from accept_until].freeze

    # The keywords of each association a mapping of Key IDs gives, checked
    # as a KeyChain checks them. ArgumentError names the Key ID.
    #
    #   KeyChain.options('1' => { 'algorithm' => 'md5', 'key' => 'secret' })
    #   # => [{ key_id: 1, algorithm: :md5, key: 'secret' }]
    def self.options(tree)
      raise ArgumentError, 'keys: a mapping of Key IDs' unless tree.is_a?(Hash) && !tree.empty?

      list = tree.map do |id, fields|
        what = "key #{id}"
        raise ArgumentError, "#{what}: not a mapping" unless fields.is_a?(Hash)

        fields = fields.transform_keys(&:to_s)
        unknown = fields.keys - FIELDS
        raise ArgumentError, "#{what}: unknown #{unknown.join(', ')}; it takes #{FIELDS.join(', ')}" unless unknown.empty?
        raise ArgumentError, "#{what} needs a key" unless fields.key?('key')

        o = { key_id: key_id(id), algorithm: fields['algorithm'].to_s.to_sym, key: fields['key'].to_s }
        LIFETIMES.each { |l| o[l.to_sym] = time("#{what} #{l}", fields[l]) if fields.key?(l) }
        SecurityAssociation.new(**o)
        o
      rescue ArgumentError => e
        raise ArgumentError, e.message.start_with?(what) ? e.message : "#{what}: #{e.message}"
      end
      new(list)
      list
    end

    # The other way: the mapping of Key IDs, the lifetimes as times. The
    # key is in it: what shows it masks it.
    def self.tree(options)
      options.to_h do |o|
        h = { 'algorithm' => o[:algorithm].to_s, 'key' => o[:key] }
        LIFETIMES.each { |l| h[l] = o[l.to_sym].getutc.iso8601 if o[l.to_sym] }
        [o[:key_id].to_s, h]
      end
    end

    def self.key_id(id)
      Integer(id.to_s, 10)
    rescue ArgumentError
      raise ArgumentError, 'a Key ID is a whole number, 0 to 255'
    end

    def self.time(what, v)
      return v.getutc if v.is_a?(Time)

      Time.iso8601(v.to_s)
    rescue ArgumentError
      raise ArgumentError, "#{what} #{v.inspect} is not a time with its zone, as 2026-12-15T00:00:00Z"
    end
    private_class_method :key_id, :time

    # The association to send with at a time, and whether it is used past
    # its lifetime. Of those valid, the one whose sending began last, so a
    # new key takes over once its lifetime begins (3.2); on a tie, the
    # higher Key ID. With none valid, the one whose sending ended last,
    # with true: the last association "as having an infinite lifetime",
    # and a security event for the caller to log (5.1 (2)). nil when no
    # association has begun.
    def for_send(at)
      valid = @associations.select { _1.sends?(at) }
      return [valid.max_by { [_1.send_from || Time.at(0), _1.key_id] }, false] unless valid.empty?

      past = @associations.select { _1.send_until && _1.send_until <= at }
      past.empty? ? nil : [past.max_by { [_1.send_until, _1.key_id] }, true]
    end

    # The association for a Key ID on receipt (2.3.2 (2)): only that one,
    # never another key tried (3.2). Past its accept lifetime it is still
    # used when no association accepts at all and it is the one sending
    # chose last (5.1 (2)).
    def for_receive(key_id, at)
      a = @associations.find { _1.key_id == key_id } or return nil
      return a if a.accepts?(at)
      return nil if @associations.any? { _1.accepts?(at) }

      sending, expired = for_send(at)
      a if expired && sending.equal?(a)
    end

    # The Key IDs a receiver accepts at a time, for Validation.check.
    def key_ids(at)
      @associations.map(&:key_id).select { for_receive(_1, at) }
    end

    def to_hash
      @associations.map(&:to_hash)
    end
  end
end
