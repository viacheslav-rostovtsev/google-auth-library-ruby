# google-auth-library-ruby

This is Google's officially supported ruby library for performing authorization and authentication with Google APIs.

## Workflow Commands

The project uses the `toys` tool for task automation.

- **Setup**: `bundle install`
- **Tests**: `toys test` (Runs minitest tests), `toys spec` runs rspec tests, `toys integration` runs integration tests
- **Linting**: `toys rubocop` (Runs RuboCop with local configuration)
- **Documentation**: `toys yard` (Generates YARD documentation)
- **CI**: `toys ci` (Runs rubocop, tests, and yard in sequence)

## Backwards compatibility

This library is a part of the Google Cloud SDK. Backwards compatibility is of **utmost importance**.
No breaking changes to the public-facing surfaces are allowed unless we intend to ship a new major version.

## Project Standards

- **Ruby Version**: 3.2+
- **Testing**: Legacy rspec tests in `spec/`, new Minitest tests in `test/`. All newly added tests must use Minitest.
- **Style**: RuboCop. Run `toys rubocop` to check for style issues.
- **Documentation**: YARD. All public APIs should be documented. Run `toys yard` to generate documentation.
