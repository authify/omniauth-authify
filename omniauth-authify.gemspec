# frozen_string_literal: true

require_relative "lib/omniauth/authify/version"

Gem::Specification.new do |spec|
  spec.name = "omniauth-authify"
  spec.version = OmniAuth::Authify::VERSION
  spec.authors = ["Jonathan Gnagy"]
  spec.email = ["jonathan.gnagy@gmail.com"]

  spec.summary = "OmniAuth strategy for Authify, a self-hosted, multi-tenant identity provider"
  spec.description = "An OmniAuth strategy that authenticates against Authify, a self-hosted, " \
                     "multi-tenant identity provider, using the OpenID Connect authorization " \
                     "code flow with PKCE, verifying ID tokens against the organization's JWKS."
  spec.homepage = "https://github.com/authify/omniauth-authify"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.4"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = spec.homepage
  spec.metadata["changelog_uri"] = "#{spec.homepage}/blob/main/CHANGELOG.md"

  # Specify which files should be added to the gem when it is released.
  # The `git ls-files -z` loads the files in the RubyGem that have been added into git.
  gemspec = File.basename(__FILE__)
  spec.files = IO.popen(%w[git ls-files -z], chdir: __dir__, err: IO::NULL) do |ls|
    ls.readlines("\x0", chomp: true).reject do |f|
      (f == gemspec) ||
        f.start_with?(*%w[bin/ test/ spec/ features/ .git appveyor Gemfile])
    end
  end
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib"]

  spec.add_dependency "base64", "~> 0.2"
  spec.add_dependency "jwt", ">= 3.3.1", "< 4"
  spec.add_dependency "omniauth", ">= 2.4.3", "< 3"
  # Already required transitively by omniauth-oauth2; constraining it directly
  # keeps the patched oauth2 2.1.0+ (GHSA-h4fh-g8xf-8255) in the resolution.
  spec.add_dependency "oauth2", ">= 2.1.0", "< 3"
  spec.add_dependency "omniauth-oauth2", ">= 1.9", "< 3"

  spec.add_development_dependency "rack-test",           "~> 2.1"
  spec.add_development_dependency "rake",                "~> 13.0"
  spec.add_development_dependency "rspec",               "~> 3.12"
  spec.add_development_dependency "rubocop",             "~> 1.75"
  spec.add_development_dependency "rubocop-rake",        "~> 0.7"
  spec.add_development_dependency "rubocop-rspec",       "~> 3.5"
  spec.add_development_dependency "simplecov",           "~> 0.22"
  spec.add_development_dependency "webmock",             "~> 3.24"
  spec.add_development_dependency "yard",                "~> 0.9"
end
