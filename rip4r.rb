#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

# The entry point: requires the whole library.
require 'rip/version'
require 'rip/codec'
require 'rip/entry'
require 'rip/auth'
require 'rip/message'
require 'rip/validation'
require 'rip/security_association'
require 'rip/classful'
require 'rip/runtime/clock'
require 'rip/runtime/scheduler'
require 'rip/router'
require 'rip/fault'
require 'rip/behaviour'
