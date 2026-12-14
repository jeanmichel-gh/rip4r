desc 'The unit tests, as CI runs them'
task :test do
  ruby 'test/run_unit.rb'
end

desc 'The interop tier against FRR, as root: sudo env "PATH=$PATH" bundle exec rake interop'
task :interop do
  ruby 'test/run_interop.rb'
end

task default: %i[test]
