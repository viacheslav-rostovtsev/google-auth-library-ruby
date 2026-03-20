# frozen_string_literal: true

require "helper"
require "googleauth/regional_access_boundary"

class RegionalAccessBoundaryTest < Minitest::Test
  # Simplify to a single Dummy class for verifying Mixin behavior
  class DummyCredentials
    attr_accessor :rab_endpoint_url, :access_token, :logger, :rab_disabled

    def initialize rab_endpoint_url: nil, access_token: nil, logger: nil, rab_disabled: nil
      @rab_endpoint_url = rab_endpoint_url
      @access_token = access_token
      @logger = logger
      @rab_disabled = rab_disabled if rab_disabled
    end

    def logger
      @logger
    end

    def apply! a_hash, opts = {}
      # Simulate a standard apply! populating the Authorization header
      a_hash[:authorization] = "Bearer #{@access_token}" if @access_token
      a_hash
    end
  end

  # Prepend the mixin to wrap apply!
  DummyCredentials.prepend Google::Auth::RegionalAccessBoundary

  def setup
    WebMock.enable!
  end

  def test_apply_intercepts_token_and_attaches_header
    creds = DummyCredentials.new(
      rab_endpoint_url: "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@test.com/allowedLocations",
      access_token: "dummy_token"
    )

    # Mock RAB location fetch endpoint
    stub_request(:get, creds.rab_endpoint_url).
      with(headers: { 'Authorization' => 'Bearer dummy_token' }).
      to_return(status: 200, body: '{"encodedLocations": "0xABC"}', headers: {'Content-Type' => 'application/json'})

    headers = {}
    creds.apply!(headers)

    # Verify apply! wrapped correctly
    assert_equal "Bearer dummy_token", headers[:authorization]
    assert_equal "0xABC", headers["x-allowed-locations"]
  end

  def test_apply_intercept_uses_header_token_over_accessor
    # Create a specific subclass that simulates a refresh during apply!
    klass = Class.new(DummyCredentials) do
      def apply! a_hash, opts = {}
        a_hash[:authorization] = "Bearer refreshed_token"
        a_hash
      end
    end
    klass.prepend Google::Auth::RegionalAccessBoundary

    creds = klass.new(
      rab_endpoint_url: "http://some-url",
      access_token: "old_token"
    )

    stub_request(:get, "http://some-url").
      with(headers: { 'Authorization' => 'Bearer refreshed_token' }).
      to_return(status: 200, body: '{"encodedLocations": "0xRefreshed"}', headers: {'Content-Type' => 'application/json'})

    headers = {}
    # This calls prepended apply! -> which calls our subclass apply! -> sets refreshed_token -> mixin picks it up
    creds.apply!(headers)

    assert_equal "0xRefreshed", headers["x-allowed-locations"]
  end

  def test_rab_enabled_checks
    # 1. Enabled when URL is present
    creds = DummyCredentials.new(rab_endpoint_url: "http://some-url")
    assert creds.send(:should_fetch_rab?)

    # 2. Disabled via instance variable
    creds_disabled = DummyCredentials.new(rab_endpoint_url: "http://some-url", rab_disabled: true)
    refute creds_disabled.send(:should_fetch_rab?)

    # 3. Disabled via options
    assert creds.send(:should_fetch_rab?)
    refute creds.send(:should_fetch_rab?, skip_rab: true)
    
    # 4. Disabled when URL is missing
    creds_no_url = DummyCredentials.new(rab_endpoint_url: nil)
    refute creds_no_url.send(:should_fetch_rab?)
  end

  def test_rab_allowed_locations_respects_options
    creds = DummyCredentials.new(
      rab_endpoint_url: "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@test.com/allowedLocations",
      access_token: "dummy_token"
    )
    
    assert_nil creds.rab_allowed_locations({}, skip_rab: true)
  end

  def test_fetch_rab_locations_raises_on_500
    creds = DummyCredentials.new(
      rab_endpoint_url: "http://some-url",
      access_token: "dummy_token"
    )
    
    stub_request(:get, "http://some-url").
      to_return(status: 503, body: "Service Unavailable")

    err = assert_raises Faraday::ServerError do
      creds.send(:fetch_rab_locations)
    end
    assert_equal 503, err.response[:status]
  end

  def test_fetch_rab_locations_raises_on_missing_encoded_locations
    creds = DummyCredentials.new(
      rab_endpoint_url: "http://some-url",
      access_token: "dummy_token"
    )
    
    stub_request(:get, "http://some-url").
      to_return(status: 200, body: '{"locations": ["us-central1"]}', headers: {'Content-Type' => 'application/json'})

    err = assert_raises StandardError do
      creds.send(:fetch_rab_locations)
    end
    assert_includes err.message, "Received empty or invalid value"
  end

  def test_service_account_credentials_rab_properties
    key_io = StringIO.new(MultiJson.dump({
      "type" => "service_account",
      "project_id" => "test-project",
      "private_key" => OpenSSL::PKey::RSA.new(1024).to_s,
      "client_email" => "test@test-project.iam.gserviceaccount.com"
    }))
    
    # Enabled by default
    creds = ::Google::Auth::ServiceAccountCredentials.make_creds(json_key_io: key_io)
    assert_equal false, creds.rab_disabled
    assert_equal "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@test-project.iam.gserviceaccount.com/allowedLocations", creds.rab_endpoint_url

    # Disabled explicitly
    key_io.rewind
    creds_disabled = ::Google::Auth::ServiceAccountCredentials.make_creds(json_key_io: key_io, rab_disabled: true)
    assert_equal true, creds_disabled.rab_disabled
    
    # duplicate preserves it
    creds_dup = creds_disabled.duplicate
    assert_equal true, creds_dup.rab_disabled
  end

  def test_service_account_jwt_header_credentials_rab_properties
    key_io = StringIO.new(MultiJson.dump({
      "type" => "service_account",
      "project_id" => "test-project",
      "private_key" => OpenSSL::PKey::RSA.new(1024).to_s,
      "client_email" => "test@test-project.iam.gserviceaccount.com"
    }))
    
    # Enabled by default
    creds = ::Google::Auth::ServiceAccountJwtHeaderCredentials.new(json_key_io: key_io)
    assert_equal false, creds.rab_disabled
    assert_equal "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@test-project.iam.gserviceaccount.com/allowedLocations", creds.rab_endpoint_url

    # Disabled explicitly
    key_io.rewind
    creds_disabled = ::Google::Auth::ServiceAccountJwtHeaderCredentials.new(json_key_io: key_io, rab_disabled: true)
    assert_equal true, creds_disabled.rab_disabled
  end

  def test_impersonated_service_account_credentials_rab_properties
    base_creds = Object.new # Dummy
    
    url = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@test-project.iam.gserviceaccount.com:generateAccessToken"
    creds = ::Google::Auth::ImpersonatedServiceAccountCredentials.new(
      base_credentials: base_creds, target_principal: "test@test-project.iam.gserviceaccount.com",
      impersonation_url: url, scope: "foo"
    )
    
    assert_equal false, creds.rab_disabled
    assert_equal "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@test-project.iam.gserviceaccount.com/allowedLocations", creds.rab_endpoint_url
    
    creds_disabled = ::Google::Auth::ImpersonatedServiceAccountCredentials.new(
      base_credentials: base_creds, target_principal: "test@test-project.iam.gserviceaccount.com",
      impersonation_url: url, scope: "foo", rab_disabled: true
    )
    assert_equal true, creds_disabled.rab_disabled
  end
end
