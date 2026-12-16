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
require_relative 'to_hash_catalog'

class ToHashCatalog_Test < Test::Unit::TestCase
  def test_every_entry_round_trips
    ToHashCatalog::ENTRIES.each do |klass, h|
      obj = ToHashCatalog.build(klass, h)
      assert_instance_of klass, obj
      assert_equal h, obj.to_hash, klass.name
      assert_equal obj, klass.new(obj.encode), klass.name
      assert_equal obj, ToHashCatalog.build(klass, obj.to_hash), klass.name
      assert_kind_of String, obj.to_s
      assert_match(/\A\h*\z/, obj.to_shex)
    end
  end

  # The methods every codec class answers in bgp4r, isis and the other
  # protocol repositories (routescope protocol-conventions.md, part 1),
  # public, and parse giving back what encode wrote. No to_json.
  def test_every_entry_answers_the_codec_methods
    ToHashCatalog::ENTRIES.each do |klass, h|
      obj = ToHashCatalog.build(klass, h)
      %i[encode parse to_hash to_s to_shex].each do |m|
        assert klass.public_method_defined?(m), "#{klass.name}##{m} is not public"
      end
      assert_equal obj, klass.allocate.parse(obj.encode), klass.name
      refute klass.method_defined?(:to_json, false), "#{klass.name}#to_json"
    end
  end

  def test_every_codec_class_has_an_entry
    listed = ToHashCatalog::ENTRIES.map(&:first).uniq
    missing = ToHashCatalog.codec_classes - listed
    assert_empty missing.map(&:name)
  end
end
