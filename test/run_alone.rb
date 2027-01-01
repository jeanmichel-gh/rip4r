#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
