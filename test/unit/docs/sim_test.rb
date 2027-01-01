#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'rip4r'
require 'rip/sim/http'

# docs/sim.md lists the HTTP paths, the behaviours and the event kinds;
# the code is the measure.
class SimDoc_Test < Test::Unit::TestCase
  DOC = File.read(File.expand_path('../../../docs/sim.md', __dir__))

  def test_every_path_is_in_the_table_and_no_other
    listed = DOC.scan(%r{^\| `(?:GET|POST) (/api/\w+)` \|}).flatten.sort
    assert_equal (RIP::Sim::Http::READS.keys + RIP::Sim::Http::ACTIONS.keys).sort, listed
  end

  def test_every_behaviour
    listed = DOC.scan(/^\| `(\w+)` \| [^|]+ \|$/).flatten.map(&:to_sym)
    assert_equal RIP::Behaviour::SCRIPTS.keys, listed
  end

  def test_the_event_kinds
    RIP::Sim::Injector::EVENT_KINDS.each { |k| assert_match(/`#{k}`/, DOC, k.to_s) }
  end

  def test_every_body_key_is_named
    RIP::Sim::Injector::ACTIONS.each_value do |keys|
      keys.each { |k| assert_match(/`#{k}`/, DOC, k) }
    end
  end
end
