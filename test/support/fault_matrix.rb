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

# What the fault matrix measured, as words, and the document it writes:
# docs/fault-matrix.md, as bfd4r's and ldp4r's. Used by
# test/interop/fault_matrix_test.rb, which measures, and
# test/unit/docs/fault_matrix_test.rb, which holds the document to the
# catalog.
#
# A fault's measure is what the receiver did with the one message:
#
#   { received: true,                    # its received counter rose
#     discarded: false,                  # its discarded counter rose
#     learned: { '10.1.0.0/16' => '10.0.12.2' },   # route => kernel gateway
#     found: ['bad_metric'] }            # the findings it named on the sender
#
# or { not_run: 'why' }.
module FaultMatrix
  module_function

  # The route every entry carries beside the wrong thing, and the sender.
  ROUTE = '10.1.0.0/16'
  SENDER = '10.0.12.2'
  # Over this many routes a cell gives their count.
  LISTED = 3

  def cell(m)
    return "not run: #{m[:not_run]}" if m[:not_run]
    return 'not received: the kernel dropped it' unless m[:received]

    found = m[:found].empty? ? '' : "; found: #{m[:found].join(', ')}"
    return "discarded#{found}" if m[:discarded]

    "#{learned(m[:learned])}#{found}"
  end

  def learned(routes)
    return 'learned nothing' if routes.empty?
    return "learned #{routes.size} routes" if routes.size > LISTED

    "learned #{routes.map { |p, via| via ? "#{p} via #{via}" : p }.join(', ')}"
  end

  # Does the measure do what the action expects? nil when the RFC does
  # not say (:record) or the entry was not run.
  def agrees?(action, m)
    return nil if m[:not_run]

    case action
    when :discard then !m[:received] || m[:discarded]
    when :ignore_entry then m[:received] && !m[:discarded] && m[:learned].keys == [ROUTE]
    when :use_sender then m[:received] && !m[:discarded] && m[:learned][ROUTE] == SENDER
    when :accept then m[:received] && !m[:discarded] && m[:learned].key?(ROUTE)
    end
  end

  # A cell in bold differs from what the RFC expects.
  def shown(action, m)
    c = cell(m)
    agrees?(action, m) == false ? "**#{c}**" : c
  end

  EXPECT = {
    discard: 'discard', ignore_entry: 'ignore the entry', use_sender: 'use the sender',
    accept: 'accept', record: 'record'
  }.freeze

  # faults: [{ name:, description:, action:, rfc:, rip4rd: measure }]
  # behaviours: [{ name:, description:, expect:, rfc:, rip4rd: words }]
  def render(faults, behaviours, versions:, date:, kernel:)
    lines = <<~TEXT.lines(chomp: true)
      # The fault matrix

      What rip4rd does with each crafted message of `RIP::Fault::CATALOG`,
      against what the RFC expects, and with each of `RIP::Behaviour`'s
      scripts. As bfd4r's and ldp4r's `docs/fault-matrix.md`.

      **Generated** by `test/interop/fault_matrix_test.rb` on #{date}, Linux #{kernel},
      #{versions}. Do not edit it by hand; run it again, as root:

      ```sh
      sudo RIP4R_MATRIX_DOC=docs/fault-matrix.md ruby -I. test/interop/fault_matrix_test.rb
      ```

      `test/unit/docs/fault_matrix_test.rb` fails when the catalog or the
      behaviours gain or lose an entry this document does not show.

      ## The faults

      rip4r-sim and rip4rd run in two network namespaces joined by a veth
      pair: rip4rd at 10.0.12.1/24, rip4r-sim at #{SENDER}/24. The
      receiver's reverse-path filter is off, so a source off the link
      reaches it (`docs/sim.md`). Each entry gets a fresh rip4rd, set up
      as the entry asks (`receive: rip1`, a password), and one message,
      sent to 10.0.12.1 by `POST /api/fault`. Then rip4rd is read: its
      counters (`show.counters`), the findings it named on the sender
      (`show.neighbors`) and the routes in its kernel, with their gateway.

      Every entry carries #{ROUTE}, metric 1, beside the one wrong thing.
      So:

      - **discarded**: rip4rd's discarded counter rose, and it learned nothing.
      - **learned**: what reached its kernel, and through which gateway.
      - **found**: the findings rip4rd counted against the sender.
      - **not received**: rip4rd's received counter did not rise.

      "record" means the RFC does not say what a receiver does: the matrix
      records it. "not run" says why rip4rd cannot meet the entry yet. A
      cell in bold differs from what the RFC expects.

      | Case | What | RFC expects | rip4rd |
      | --- | --- | --- | --- |
    TEXT
    faults.each do |r|
      lines << "| `#{r[:name]}` | #{r[:description]} | #{EXPECT.fetch(r[:action])} (#{r[:rfc]}) | " \
               "#{shown(r[:action], r[:rip4rd])} |"
    end
    differ = faults.select { agrees?(_1[:action], _1[:rip4rd]) == false }.map { "`#{_1[:name]}`" }
    lines << ''
    lines << if differ.empty?
               'rip4rd does what the RFC expects in every entry it was given.'
             else
               "rip4rd differs from the RFC on #{differ.join(', ')}."
             end
    lines.concat(<<~TEXT.lines(chomp: true))

      ## The behaviours

      Three namespaces: rip4rd, with rip4r-sim on each of its two links,
      s at #{SENDER} and t at 10.0.13.2. rip4rd's timers are update 5 s,
      timeout 15 s and garbage 10 s, so the times are short; RFC 2453 3.8's
      are 30, 180 and 120 s. Each script runs on a neighbor of its own, with
      a prefix of its own. "We expect" is what the script expects of rip4rd,
      held in one process by `test/functional/behaviours_test.rb`; the cell
      is what rip4rd did over the wire, timed from the script's first act.

      | Script | It | We expect | rip4rd |
      | --- | --- | --- | --- |
    TEXT
    behaviours.each do |b|
      lines << "| `#{b[:name]}` | #{b[:description]} | #{b[:expect]} (#{b[:rfc]}) | #{b[:rip4rd]} |"
    end
    "#{lines.join("\n")}\n"
  end
end
