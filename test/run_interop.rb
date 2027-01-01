#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++
# The interop tier: test/interop against FRR, as root. A case omits
# without FRR unless RIP4R_REQUIRE_FRR is set. See test/support/frr_rip.rb.
root = File.expand_path('..', __dir__)
$LOAD_PATH.unshift(root) unless $LOAD_PATH.include?(root)
Dir.chdir(root)

require 'test/unit'
Dir['test/interop/**/*_test.rb'].sort.each { |f| require "./#{f}" }
