require File.expand_path('rip/version', __dir__)

Gem::Specification.new do |s|
  s.name = 'rip4r'
  s.version = RIP::VERSION
  s.authors = ['Jean-Michel Esnault']
  s.summary = 'RIP in Ruby: build, parse and check RIP messages'
  s.description = 'A pure Ruby library to build, parse and send RIP-1, RIP-2 (RFC 2453, 4822) ' \
                  'and RIPng (RFC 2080), valid or not, for routing labs and protocol tests.'
  s.homepage = 'https://github.com/jeanmichel-gh/rip4r'
  s.license = 'GPL-3.0-or-later'
  s.require_paths = ['.']
  s.bindir = 'exe'
  # rip4rd comes with the sockets, rip.md's step 4b.
  s.executables = %w[rip4r-cli]
  # 3.2, as bfd4r, ldp4r, isis, ospfv2 and bgp4r.
  s.required_ruby_version = '>= 3.2'
  # A test must not load this file: git ls-files fails where there is
  # no .git, as in a Docker image (bgp4r CLAUDE.md).
  s.files = `git ls-files -z`.split("\x0")
end
