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

# Each unit and functional test file run alone, in its own Ruby, so a
# file that leans on another's require fails here. run_unit.rb and
# run_functional.rb load theirs in one process, where a missing require
# goes unseen.
require 'rbconfig'

failed = Dir['test/{unit,functional}/**/*_test.rb'].sort.reject do |f|
  system(RbConfig.ruby, '-I.', f, out: File::NULL, err: File::NULL)
end
failed.each { |f| warn "fails alone: #{f}" }
puts "#{Dir['test/{unit,functional}/**/*_test.rb'].size} files run alone, #{failed.size} failed"
exit(failed.empty?)
