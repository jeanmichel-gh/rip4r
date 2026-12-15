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

require 'strscan'

module RIP
  module Daemon
    # rip4rd's file as set lines, Junos's form, which bgp4rd and ospfd
    # take too and routescope's Config pane diffs:
    #
    #   set interfaces eth1 address 10.0.12.1/24
    #   set interfaces eth1 cost 2
    #   set redistribute 10.9.0.0/16 metric 2
    #   set kernel metric 120
    #   delete interfaces eth2
    #
    # The tree is the file's, with String keys (Config#tree). A
    # redistributed route is named by its prefix, so one line names one
    # route. A value is a token: true and false, a whole or a decimal
    # number, or a word; one in double quotes is a word whatever it looks
    # like, so a password "1234" stays a String.
    #
    # The functions answer a new tree and leave the one given alone, so a
    # line that fails leaves the caller with what it had.
    module SetLines
      class Error < StandardError; end

      # Lists in the file, named by one of their keys.
      KEYED = { 'redistribute' => 'prefix' }.freeze

      module_function

      # The lines that make tree, in the tree's order.
      def to_set(tree)
        lines = []
        render([], keyed(tree), lines)
        lines
      end

      # tree with lines applied: set gives a path its value, delete takes
      # a path away and what is under it.
      def apply(tree, lines)
        t = keyed(tree)
        Array(lines).each_with_index do |raw, i|
          line = raw.to_s.strip
          next if line.empty? || line.start_with?('#')

          verb, *path = tokens(line, i + 1)
          case verb
          when 'set'
            raise Error, "line #{i + 1}: set needs a path and a value: #{line}" if path.size < 2

            set(t, path[0..-2].map(&:to_s), path.last, i + 1)
          when 'delete'
            raise Error, "line #{i + 1}: delete needs a path: #{line}" if path.empty?

            unset(t, path.map(&:to_s), i + 1)
          else
            raise Error, "line #{i + 1}: #{verb.inspect} is not set or delete"
          end
        end
        listed(t)
      end

      # The lines that turn running into candidate: a set for each value
      # new or changed, and a delete for each path gone, named once at the
      # highest point that has gone whole. Loaded on running, they give
      # candidate. mask: a path whose last key it names shows the value
      # given instead.
      def compare(running, candidate, mask: {})
        before = leaves(running)
        after = leaves(candidate)
        lines = []
        gone = []
        (before.keys | after.keys).each do |path|
          next if before[path] == after[path]

          if after.key?(path)
            lines << line('set', path, mask.fetch(path.last, after[path]))
          else
            root = gone_root(path, after)
            lines << line('delete', root) unless gone.include?(root)
            gone << root
          end
        end
        lines
      end

      # Every path to a value, and the value.
      def leaves(tree)
        to_set(tree).to_h do |l|
          *path, value = tokens(l, 0).drop(1)
          [path.map(&:to_s), value]
        end
      end

      # A token for value: quoted when it would read back as something
      # else.
      def token(value)
        case value
        when true, false, Integer then value.to_s
        when Float then value == value.floor ? value.to_i.to_s : value.to_s
        else
          s = value.to_s
          s.match?(/\A[^\s"\\]+\z/) && typed(s).is_a?(String) ? s : "\"#{s.gsub(/["\\]/) { "\\#{_1}" }}\""
        end
      end

      # A path's words are read back as Strings whatever they look like,
      # so a Key ID 1 needs no quotes there; a value's do.
      def line(verb, path, value = :none)
        ([verb] + path.map { word(_1) } + (value == :none ? [] : [token(value)])).join(' ')
      end

      def word(key)
        s = key.to_s
        s.match?(/\A[^\s"\\]+\z/) ? s : token(s)
      end

      # The line's words: double quotes hold spaces, \" and \\ inside
      # them; an unquoted word is typed.
      def tokens(line, number)
        out = []
        s = StringScanner.new(line)
        until s.eos?
          next if s.skip(/\s+/)

          if s.skip(/"/)
            word = +''
            until s.skip(/"/)
              raise Error, "line #{number}: a quote is not closed" if s.eos?

              word << (s.skip(/\\/) ? s.getch : s.getch)
            end
            out << word
          else
            out << typed(s.scan(/[^\s"]+/) || raise(Error, "line #{number}: a quote inside a word"))
          end
        end
        out
      end

      def typed(word)
        case word
        when 'true' then true
        when 'false' then false
        when /\A-?\d+\z/ then Integer(word, 10)
        when /\A-?\d+\.\d+\z/ then Float(word)
        else word
        end
      end

      def render(path, value, lines)
        if value.is_a?(Hash)
          value.each { |k, v| render(path + [k.to_s], v, lines) }
        elsif !value.nil?
          lines << line('set', path, value)
        end
      end

      def set(tree, path, value, number)
        node = tree
        path[0..-2].each_with_index do |k, i|
          node[k] = {} unless node.key?(k)
          node = node[k]
          raise Error, "line #{number}: #{path[0..i].join(' ')} is a value, not a block" unless node.is_a?(Hash)
        end
        if node[path.last].is_a?(Hash)
          raise Error, "line #{number}: #{path.join(' ')} is a block: set one of its keys"
        end

        node[path.last] = value
      end

      def unset(tree, path, number)
        parents = [tree]
        path[0..-2].each do |k|
          node = parents.last[k]
          raise Error, "line #{number}: nothing at #{path.join(' ')} to delete" unless node.is_a?(Hash)

          parents << node
        end
        raise Error, "line #{number}: nothing at #{path.join(' ')} to delete" unless parents.last.key?(path.last)

        parents.last.delete(path.last)
        # A block left empty goes too: an interface with no keys is no
        # interface.
        (path.size - 1).downto(1) do |i|
          break unless parents[i].empty?

          parents[i - 1].delete(path[i - 1])
        end
      end

      def gone_root(path, after)
        (1..path.size).each do |n|
          return path[0, n] if after.keys.none? { _1[0, n] == path[0, n] }
        end
        path
      end

      # A copy with each keyed list a mapping by its key, for set lines.
      def keyed(tree)
        copy(tree).to_h do |k, v|
          field = KEYED[k]
          next [k, v] unless field && v.is_a?(Array)

          [k, v.to_h do |e|
            raise Error, "a #{k} entry is not a mapping: #{e.inspect}" unless e.is_a?(Hash)

            e = e.transform_keys(&:to_s)
            [e.fetch(field) { raise Error, "a #{k} entry has no #{field}" }.to_s, e.except(field)]
          end]
        end
      end

      # The other way: each keyed mapping a list again, as the file has it.
      def listed(tree)
        tree.to_h do |k, v|
          field = KEYED[k]
          next [k, v] unless field && v.is_a?(Hash)

          [k, v.map { |key, rest| { field => key }.merge(rest.is_a?(Hash) ? rest : {}) }]
        end
      end

      def copy(value)
        case value
        when Hash then value.to_h { [_1.to_s, copy(_2)] }
        when Array then value.map { copy(_1) }
        when String then value.dup
        else value
        end
      end
    end
  end
end
