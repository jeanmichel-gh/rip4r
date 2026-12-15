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
require 'time'
require_relative '../../rip4r'
require_relative '../support/rip4rd_lab'
require_relative '../support/fault_matrix'

# The fault matrix (routescope docs/design/rip.md, step 5b): every entry
# of RIP::Fault::CATALOG and every script of RIP::Behaviour, sent by
# rip4r-sim to rip4rd over the wire. rip4rd must do what the RFC
# expects, and what each script expects of it. With RIP4R_MATRIX_DOC set
# to a path, it writes the matrix there (docs/fault-matrix.md):
#
#   sudo RIP4R_MATRIX_DOC=docs/fault-matrix.md ruby -I. test/interop/fault_matrix_test.rb
#
#   r eth1 10.0.12.1 --- 10.0.12.2 eth1 s (rip4r-sim)
#   r eth2 10.0.13.1 --- 10.0.13.2 eth1 t (rip4r-sim), for the behaviours
class FaultMatrix_Test < Test::Unit::TestCase
  include Rip4rdLab::Waiting

  self.test_order = :defined

  R = '10.0.12.1'
  S = FaultMatrix::SENDER
  T = '10.0.13.2'
  ROUTE = FaultMatrix::ROUTE
  TIMERS = Rip4rdLab::TIMERS
  # How long a message may take to be counted, before it is "not received".
  ARRIVAL = 3

  @faults = nil
  @behaviours = nil
  class << self
    attr_accessor :faults, :behaviours
  end

  def self.shutdown
    path = ENV['RIP4R_MATRIX_DOC']
    return unless path && faults && behaviours

    File.write(path, FaultMatrix.render(faults, behaviours, versions: "rip4r #{RIP::VERSION}, Ruby #{RUBY_VERSION}",
                                                            date: Time.now.utc.strftime('%F'), kernel: `uname -r`.strip))
  end

  def teardown
    @lab&.stop
  end

  def post(name, path, body = {})
    code, answer = @lab.sim(name, 'POST', path, body)
    assert_equal 200, code, "#{name} #{path}: #{answer}"
    answer
  end

  def status(name) = @lab.sim(name, 'GET', '/api/status')[1]
  def route(prefix) = @lab.call('r', 'show.routes', 'prefix' => prefix)&.first
  def via(prefix) = @lab.rip_routes('r').find { _1[0] == prefix }&.at(3)
  def counters = @lab.call('r', 'show.counters')

  # Seconds until the block is true, polled every 0.1 s; nil after limit.
  def time_to(limit, from = now)
    until (yield)
      return nil if now - from > limit

      sleep 0.1
    end
    (now - from).round(1)
  end

  # --- The faults ---

  def test_faults
    Rip4rdLab.need(self)
    @lab = Rip4rdLab.new('rip4r-fm').namespaces('r', 's')
    @lab.link('r', 'eth1', "#{R}/24", 's', 'eth1', "#{S}/24")
    @lab.rp_filter('r', 'eth1', 0)
    @lab.rip4r_sim('s', 'eth1', "#{S}/24")
    control = { name: :valid, description: 'a correct version 2 response, the control', action: :accept,
                rfc: '2453 3.9.2' }
    rows = [control.merge(rip4rd: measure(nil))]
    RIP::Fault.catalog.each do |e|
      rows << { name: e[:name], description: e[:description], action: e[:action], rfc: e[:rfc].sub('RFC ', ''),
                rip4rd: measure(e) }
    end
    # rip4rd does what the RFC expects, and names what it receives under
    # the catalog's finding. Every row that does not, at once.
    wrong = rows.select do |r|
      m = r[:rip4rd]
      FaultMatrix.agrees?(r[:action], m) == false ||
        (m[:received] && r[:name] != :valid && !m[:found].include?(r[:name].to_s))
    end
    assert_equal [], wrong.map { "#{_1[:name]}: #{FaultMatrix.cell(_1[:rip4rd])}" },
                 rows.map { "#{_1[:name]}: #{FaultMatrix.cell(_1[:rip4rd])}" }.join("\n")
    self.class.faults = rows
  end

  # A fresh rip4rd set up as the entry asks, one message, and what it did.
  def measure(e)
    return { not_run: "RIPng is rip.md's step 9" } if e && e[:ripng]

    start(e ? e[:context] : {}, e && RIP::Fault.keys(e[:name]))
    before = counters
    answer = if e
               post('s', '/api/fault', 'case' => e[:name].to_s, 'to' => R)
             else
               post('s', '/api/send', 'to' => R, 'entries' => [{ 'prefix' => ROUTE, 'metric' => 1 }])
             end
    # A keyed entry's history comes first: all that was sent arrives.
    received = time_to(ARRIVAL) { counters['received'].to_i >= before['received'].to_i + answer['sent'].to_i }
    return { received: false } unless received

    after = counters
    n = @lab.call('r', 'show.neighbors').find { _1['address'] == answer['source'] } || {}
    { received: true, discarded: after['discarded'].to_i > before['discarded'].to_i, learned: learned,
      found: n.fetch('bad_messages', {}).keys + n.fetch('bad_entries', {}).keys }
  end

  def start(context, keys = nil)
    iface = { 'address' => "#{R}/24" }
    iface['receive'] = context[:receive].to_s if context[:receive]
    iface['password'] = context[:password] if context[:password]
    iface['keys'] = keys if keys
    @lab.stop_rip4rd('r')
    @lab.ip('r', 'route flush proto 189')
    @lab.rip4rd('r', 'interfaces' => { 'eth1' => iface })
    eventually(10, 'rip4rd up') { @lab.call('r', 'show.interfaces')&.first&.fetch('state') == 'up' }
  end

  # The routes rip4rd learned, each with its gateway in the kernel.
  def learned
    # A keyed entry's history route is not the entry's.
    table = @lab.call('r', 'show.routes').select do
      _1['from'] && _1['metric'] < RIP::Router::INFINITY && _1['prefix'] != RIP::Fault::BEFORE_ROUTE
    end
    eventually(3, 'the learned routes in the kernel') do
      kernel = @lab.rip_routes('r').to_h { [_1[0], _1[3]] }
      table.to_h { [_1['prefix'], kernel[_1['prefix']]] } if table.all? { kernel.key?(_1['prefix']) }
    end
  end

  # --- The behaviours ---

  def test_behaviours
    Rip4rdLab.need(self)
    @lab = Rip4rdLab.new('rip4r-fb').namespaces('r', 's', 't')
    @lab.link('r', 'eth1', "#{R}/24", 's', 'eth1', "#{S}/24")
    @lab.link('r', 'eth2', '10.0.13.1/24', 't', 'eth1', "#{T}/24")
    @lab.rip4rd('r', 'interfaces' => { 'eth1' => { 'address' => "#{R}/24" },
                                       'eth2' => { 'address' => '10.0.13.1/24' } })
    eventually(10, 'rip4rd up') { @lab.call('r', 'show.interfaces')&.all? { _1['state'] == 'up' } }
    @lab.rip4r_sim('s', 'eth1', "#{S}/24")
    @lab.rip4r_sim('t', 'eth1', "#{T}/24")
    rows = RIP::Behaviour::SCRIPTS.map do |name, (does, expect, rfc)|
      cell, agrees = send(name)
      %w[s t].each { post(_1, '/api/stop') }
      { name: name, description: does, expect: expect, rfc: rfc, rip4rd: cell, agrees: agrees }
    end
    assert_equal [], rows.reject { _1[:agrees] }.map { "#{_1[:name]}: #{_1[:rip4rd]}" },
                 rows.map { "#{_1[:name]}: #{_1[:rip4rd]}" }.join("\n")
    self.class.behaviours = rows
  end

  def neighbor(name, prefix, **more)
    body = { 'routes' => prefix ? [{ 'prefix' => prefix, 'metric' => 1 }] : [], 'timers' => { 'update' => TIMERS['update'] } }
    post(name, '/api/neighbor', body.merge(more.transform_keys(&:to_s)))
  end

  def learn(prefix, gateway)
    eventually(2 * TIMERS['update'] + 2, "#{prefix} via #{gateway}") { via(prefix) == gateway }
  end

  # Its routes time out, are sent with metric 16, and go a garbage time
  # later. Timed from the script's start; s's last update was 0 to 5 s
  # before it.
  def silent
    p = '10.11.0.0/16'
    neighbor('s', p)
    learn(p, S)
    t0 = now
    post('s', '/api/behave', 'name' => 'silent', 'after' => 0)
    down = time_to(TIMERS['timeout'] + 5, t0) { route(p)&.fetch('metric') == 16 && via(p).nil? }
    return ["still metric #{route(p)&.fetch('metric')} after #{TIMERS['timeout'] + 5} s", false] unless down

    garbage = time_to(TIMERS['garbage'] + 5) { route(p).nil? }
    return ["metric 16 after #{down} s, still there #{TIMERS['garbage'] + 5} s later", false] unless garbage

    ["metric 16 and out of the kernel after #{down} s, gone #{garbage} s later (timeout #{TIMERS['timeout']} s, " \
     "garbage #{TIMERS['garbage']} s)",
     down.between?(TIMERS['timeout'] - TIMERS['update'] - 1, TIMERS['timeout'] + 1) &&
       garbage.between?(TIMERS['garbage'] - 1, TIMERS['garbage'] + 1)]
  end

  # The route starts deletion at the first poison; the repeats, every
  # 2 s, leave its deadline as it is.
  def poison
    p = '10.12.0.0/16'
    neighbor('s', p)
    learn(p, S)
    t0 = now
    post('s', '/api/behave', 'name' => 'poison', 'after' => 0, 'period' => 2)
    down = time_to(5, t0) { route(p)&.fetch('metric') == 16 && via(p).nil? }
    return ["still metric #{route(p)&.fetch('metric')} after 5 s", false] unless down

    garbage = time_to(TIMERS['garbage'] + 5) { route(p).nil? }
    return ["metric 16 after #{down} s, still there #{TIMERS['garbage'] + 5} s later", false] unless garbage

    ["metric 16 and out of the kernel after #{down} s, gone #{garbage} s later, with poison every 2 s " \
     "(garbage #{TIMERS['garbage']} s)",
     down < 1 && garbage.between?(TIMERS['garbage'] - 1, TIMERS['garbage'] + 1)]
  end

  # t gives rip4rd a route, and s, with split horizon off, sends it back.
  # When t withdraws it, rip4rd's poison reaches s. Does rip4rd take s's
  # route back, and for how long? Over the wire nothing is lost, so the
  # case of the poison lost is test/functional/behaviours_test.rb's.
  # Timed from metric 16 at rip4rd: t, a correct router, holds its own
  # triggered update 1 to 5 s after its last.
  def no_split_horizon
    p = '10.13.0.0/16'
    neighbor('t', p)
    learn(p, T)
    neighbor('s', nil, behaviour: 'no_split_horizon')
    eventually(2 * TIMERS['update'] + 2, 's learning it from rip4rd') do
      status('s').dig('neighbor', 'routes')&.any? { _1['prefix'] == p && _1['metric'] < 16 }
    end
    # One of s's updates since, with the route back in it.
    sent = status('s').dig('neighbor', 'counters', 'sent').to_i
    eventually(TIMERS['update'] + 2, 'an update from s') { status('s').dig('neighbor', 'counters', 'sent').to_i > sent }
    post('t', '/api/routes', 'withdraw' => [p])
    eventually(TIMERS['update'] + 2, "#{p} at metric 16") { route(p)&.fetch('metric') == 16 }
    t0 = now
    taken = nil
    while now - t0 < 2 * TIMERS['update']
      r = route(p)
      if r && r['metric'] < 16 && r['from'] == S
        taken ||= [now - t0, r['metric']]
        taken[2] = now - t0
      end
      sleep 0.1
    end
    back = if taken
             "taken from s at metric #{taken[1]}, for #{(taken[2] - taken[0]).round(1)} s"
           else
             "s's route back never taken in #{2 * TIMERS['update']} s"
           end
    ["after t withdrew it and it went to metric 16: #{back} (our split horizon: poisoned reverse)",
     taken.nil? || taken[2] - taken[0] < TIMERS['update']]
  end

  # s withdraws and gives back a route every 2.5 s for 15 s. s is a
  # correct router, so its own triggered updates are held 1 to 5 s, and
  # rip4rd sees only the changes s sends. Each change rip4rd sees asks
  # for a triggered update; held 1 to 5 s apart, and left to the regular
  # update when it comes first, they are fewer than the changes and than
  # one a second (3.10.1). test/functional/behaviours_test.rb holds the
  # 1 to 5 s on a manual clock.
  def flap
    p = '10.14.0.0/16'
    neighbor('s', p)
    learn(p, S)
    window = 15
    c0 = counters
    post('s', '/api/behave', 'name' => 'flap', 'prefix' => p, 'period' => 2.5, 'after' => 0)
    t0 = now
    seen = 0
    last = route(p)&.fetch('metric')
    while now - t0 < window
      m = route(p)&.fetch('metric')
      seen += 1 if m != last
      last = m
      sleep 0.1
    end
    c1 = counters
    triggered = c1['triggered'].to_i - c0['triggered'].to_i
    left = c1['triggered_suppressed'].to_i - c0['triggered_suppressed'].to_i
    ["#{(window / 2.5).to_i} changes in #{window} s, #{seen} seen by rip4rd; triggered updates: #{triggered} sent, " \
     "#{left} left to the regular update",
     seen >= 2 && triggered.between?(1, [seen, window].min)]
  end

  # s gives a route; t starts to give it at the same metric; s goes
  # quiet. With the heuristic of 3.9.2, rip4rd takes t's once s's is
  # halfway to its timeout, without going to 16 first.
  def equal_metric
    p = '10.15.0.0/16'
    neighbor('s', p)
    learn(p, S)
    neighbor('t', nil, behaviour: 'equal_metric', prefix: p, metric: 1, after: 0)
    eventually(TIMERS['update'] + 2, "rip4rd hearing t's route") do
      @lab.call('r', 'show.neighbors').find { _1['address'] == T }
    end
    sleep TIMERS['update'] + 1
    kept = via(p) == S
    t0 = now
    post('s', '/api/behave', 'name' => 'silent', 'after' => 0)
    went16 = false
    switched = time_to(TIMERS['timeout'] + TIMERS['update'], t0) do
      went16 ||= route(p)&.fetch('metric') == 16
      via(p) == T
    end
    return ["kept s's: #{kept}; never took t's in #{TIMERS['timeout'] + TIMERS['update']} s", false] unless switched

    ["#{kept ? 'kept' : 'did not keep'} s's route while s talked; took t's #{switched} s after s went quiet" \
     "#{went16 ? ', after metric 16' : ', without metric 16 first'} (timeout #{TIMERS['timeout']} s)",
     kept && !went16]
  end

  # s sends a full update every 100 ms for 3 s: rip4rd counts them, and
  # its route stays as it is, read every 0.1 s. (rip4rd's counters of
  # triggered updates would count the previous scripts' routes timing
  # out, so they are not the measure.)
  def storm
    p = '10.16.0.0/16'
    neighbor('s', p)
    learn(p, S)
    r0 = route(p).slice('metric', 'from')
    c0 = counters
    post('s', '/api/behave', 'name' => 'storm', 'after' => 0, 'period' => 0.1)
    t0 = now
    changed = 0
    while now - t0 < 3
      changed += 1 unless route(p)&.slice('metric', 'from') == r0 && via(p) == S
      sleep 0.1
    end
    post('s', '/api/stop', 'script' => true)
    n = counters['received'].to_i - c0['received'].to_i
    ["#{n} messages in 3 s counted; #{p} kept at metric #{r0['metric']} via #{r0['from']}" \
     "#{changed.zero? ? ' throughout' : ", but changed in #{changed} reads"}",
     n >= 20 && changed.zero?]
  end
end
