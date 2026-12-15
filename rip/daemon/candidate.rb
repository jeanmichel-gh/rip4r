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

require 'rip/daemon/config'
require 'rip/daemon/set_lines'

module RIP
  module Daemon
    # The candidate configuration: a copy of the running one that the
    # config.* methods edit, compare, commit, discard and roll back, as
    # bgp4rd's (rip.md, "Its API"). The methods and their answers are
    # bgp4rd's, since routescope's Config pane reads them:
    #
    #   rip4r-cli config.load '{"lines":["set interfaces eth1 cost 2"]}'
    #   rip4r-cli config.compare
    #   rip4r-cli config.commit '{"check":true}'
    #   rip4r-cli config.commit '{"comment":"cost"}'
    #   rip4r-cli config.rollback '{"number":1}'
    #
    # It lives in the Core, on the loop's one thread, so it needs no lock.
    # A commit changes the running rip4rd, not its file: a restart reads
    # the file again.
    #
    # The candidate is always a file rip4rd would read, defaults in: lines
    # that make it one that Config refuses leave it as it was, with the
    # reason in errors. A password shown masked and sent back masked keeps the
    # running one (rip.md: "a config.* commit that keeps the mask keeps
    # the secret").
    class Candidate
      # Configurations kept behind the running one.
      ROLLBACKS = 20
      MASKED = { 'password' => Config::MASK, 'key' => Config::MASK }.freeze

      # core answers config, reconfigure(config, check:) and wall.
      def initialize(core)
        @core = core
        @running = core.config.tree
        @candidate = SetLines.copy(@running)
        @previous = []
        @commits = []
      end

      # show.configuration: the running file, or the candidate; as the
      # mapping, or with format "set" as set lines. Masked either way.
      def configuration(params)
        p = strings(params, %w[format candidate])
        tree = p['candidate'] == true ? @candidate : @running
        case p['format']
        when nil then Config.new(tree).shown
        when 'set' then "#{SetLines.compare({}, tree, mask: MASKED).join("\n")}\n"
        else raise ArgumentError, "format #{p['format'].inspect}: set, or none for the mapping"
        end
      end

      # config.changed: true or false.
      def changed?(params)
        strings(params, [])
        @running != @candidate && !compare_lines.empty?
      end

      # config.compare: the set and delete lines from running to candidate.
      def compare(params)
        strings(params, [])
        compare_lines
      end

      # config.replace: lines are the whole candidate.
      def replace(params)
        lines = strings(params, %w[lines])['lines']
        edit { SetLines.apply({}, lines(lines)) }
      end

      # config.load: lines on top of the candidate.
      def load(params)
        lines = strings(params, %w[lines])['lines']
        edit { SetLines.apply(@candidate, lines(lines)) }
      end

      # config.discard: the candidate is the running file again.
      def discard(params)
        strings(params, [])
        @candidate = SetLines.copy(@running)
        { discarded: true, changed: false }
      end

      # config.commit: check: true says what it would do; otherwise it
      # does it. { ok, errors, warnings, changes }: errors stop it, and
      # warnings say what it costs.
      def commit(params)
        p = strings(params, %w[check comment])
        changes = compare_lines
        plan = @core.reconfigure(Config.new(@candidate), check: true)
        return answer(false, plan[:errors], [], changes) unless plan[:errors].empty?
        return answer(true, [], plan[:warnings], changes) if p['check'] == true
        return answer(true, [], [], []) if changes.empty?

        @core.reconfigure(Config.new(@candidate))
        @previous.unshift(@running)
        @previous.pop while @previous.size > ROLLBACKS
        @commits.unshift({ time: @core.wall.utc.strftime('%Y-%m-%dT%H:%M:%S.%LZ'),
                           comment: p['comment']&.to_s, changes: changes.size })
        @commits.pop while @commits.size > ROLLBACKS
        @running = SetLines.copy(@candidate)
        answer(true, [], plan[:warnings], changes)
      end

      # config.history: newest first; row i is rollback i + 1's commit.
      def history(params)
        strings(params, [])
        @commits.map(&:dup)
      end

      # config.rollback: configuration number becomes the candidate, to be
      # committed or discarded; 0 is the running one.
      def rollback(params)
        p = strings(params, %w[number])
        n = begin
          Integer(p.fetch('number', 0))
        rescue ArgumentError, TypeError
          raise ArgumentError, "number must be a whole number, got #{p['number'].inspect}"
        end
        unless n.between?(0, @previous.size)
          raise ArgumentError, "rollback #{n} does not exist: this rip4rd has " \
                               "#{@previous.empty? ? 'only 0, the running configuration' : "0 to #{@previous.size}"}"
        end

        @candidate = SetLines.copy(n.zero? ? @running : @previous[n - 1])
        { rollback: n, changed: !compare_lines.empty? }
      end

      private

      def compare_lines = SetLines.compare(@running, @candidate, mask: MASKED)

      def answer(ok, errors, warnings, changes)
        { ok: ok, errors: errors, warnings: warnings, changes: changes }
      end

      # The new candidate, kept only if Config reads it, as Config gives
      # it back: with the defaults, so a key left out and a key at its
      # default compare the same.
      def edit
        @candidate = Config.new(unmask(yield)).tree
        { errors: [] }
      rescue SetLines::Error, Config::Error => e
        { errors: [e.message] }
      end

      # A password or a key sent back as the mask is the running one.
      def unmask(tree)
        (tree['interfaces'] || {}).each do |name, i|
          next unless i.is_a?(Hash)

          if i['password'] == Config::MASK
            i['password'] = kept(['interfaces', name, 'password'], "interface #{name} password", "#{name} has no password")
          end
          (i['keys'].is_a?(Hash) ? i['keys'] : {}).each do |id, k|
            next unless k.is_a?(Hash) && k['key'] == Config::MASK

            k['key'] = kept(['interfaces', name, 'keys', id.to_s, 'key'], "interface #{name} key #{id}",
                            "#{name} has no key #{id}")
          end
        end
        tree
      end

      def kept(path, what, none)
        @running.dig(*path) or raise Config::Error, "#{what}: #{Config::MASK} is the mask, and #{none} to keep"
      end

      def lines(v)
        raise ArgumentError, 'lines is a list of set and delete lines' unless v.is_a?(Array)

        v.map(&:to_s)
      end

      # The parameters, refusing a name this does not read.
      def strings(params, known)
        h = (params || {}).to_h { [_1.to_s, _2] }
        unknown = h.keys - known
        return h if unknown.empty?

        raise ArgumentError, "unknown parameter(s) #{unknown.join(', ')}: this takes #{known.empty? ? 'none' : known.join(', ')}"
      end
    end
  end
end
