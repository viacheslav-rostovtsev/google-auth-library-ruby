# frozen_string_literal: true

require "helper"
require "googleauth/regional_access_boundary"
require "googleauth/service_account"
require "googleauth/impersonated_service_account"
require "googleauth/external_account"
require "googleauth/compute_engine"

class RegionalAccessBoundaryTest < Minitest::Test
  class DummyServiceAccount < Google::Auth::ServiceAccountCredentials
    include Google::Auth::RegionalAccessBoundary
    def initialize issuer
      @issuer = issuer
    end
    def issuer
      @issuer
    end
    def access_token
      "dummy_sa_token"
    end
  end

  class DummyImpersonated < Google::Auth::ImpersonatedServiceAccountCredentials
    include Google::Auth::RegionalAccessBoundary
    def initialize target_principal
      @target_principal = target_principal
    end
    def target_principal
      @target_principal
    end
    def access_token
      "dummy_imp_token"
    end
  end

  class DummyGCE < Google::Auth::GCECredentials
    include Google::Auth::RegionalAccessBoundary
    def initialize
    end
    def access_token
      "dummy_gce_token"
    end
    def gce_service_account_email
      "gce-sa@my-project.iam.gserviceaccount.com"
    end
  end

  class DummyExternal < Google::Auth::ExternalAccount::IdentityPoolCredentials
    include Google::Auth::RegionalAccessBoundary
    def initialize audience
      @audience = audience
    end
    def audience
      @audience
    end
    def access_token
      "dummy_ext_token"
    end
  end

  def setup
    WebMock.enable!
  end

  def fake_sa_hash(email)
    {
      "type" => "service_account",
      "project_id" => "my-project",
      "private_key_id" => "123",
      "private_key" => "dummy",
      "client_email" => email,
      "client_id" => "123",
      "auth_uri" => "https://accounts.google.com/o/oauth2/auth",
      "token_uri" => "https://oauth2.googleapis.com/token"
    }
  end

  def test_service_account_url_generation_and_fetch
    creds = DummyServiceAccount.new("my-sa@my-project.iam.gserviceaccount.com")

    assert_equal "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/my-sa@my-project.iam.gserviceaccount.com/allowedLocations", creds.send(:rab_endpoint_url)

    stub_request(:get, creds.send(:rab_endpoint_url)).
      with(headers: { 'Authorization' => 'Bearer dummy_sa_token' }).
      to_return(status: 200, body: '{"locations": ["us-central1"], "encodedLocations": "0xABC"}', headers: {'Content-Type' => 'application/json'})

    locations = creds.send(:fetch_rab_locations)
    assert_equal "0xABC", locations
  end

  def test_impersonated_service_account_url_generation
    creds = DummyImpersonated.new("impersonated@my-project.iam.gserviceaccount.com")

    assert_equal "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/impersonated@my-project.iam.gserviceaccount.com/allowedLocations", creds.send(:rab_endpoint_url)
    
    stub_request(:get, creds.send(:rab_endpoint_url)).
      with(headers: { 'Authorization' => 'Bearer dummy_imp_token' }).
      to_return(status: 200, body: '{"locations": ["us-central1"], "encodedLocations": "0xDEF"}', headers: {'Content-Type' => 'application/json'})

    assert_equal "0xDEF", creds.send(:fetch_rab_locations)
  end

  def test_gce_credentials_url_generation
    stub_request(:get, "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email").
      with(headers: { 'Metadata-Flavor' => 'Google' }).
      to_return(status: 200, body: "gce-sa@my-project.iam.gserviceaccount.com")

    creds = DummyGCE.new

    assert_equal "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/gce-sa@my-project.iam.gserviceaccount.com/allowedLocations", creds.send(:rab_endpoint_url)
  end

  def test_workload_identity_pool_url_generation
    creds = DummyExternal.new("//iam.googleapis.com/projects/12345/locations/global/workloadIdentityPools/my-pool/providers/my-provider")

    assert_equal "https://iamcredentials.googleapis.com/v1/projects/12345/locations/global/workloadIdentityPools/my-pool/allowedLocations", creds.send(:rab_endpoint_url)
  end

  def test_workforce_identity_pool_url_generation
    creds = DummyExternal.new("//iam.googleapis.com/locations/global/workforcePools/my-wf-pool/providers/my-provider")

    assert_equal "https://iamcredentials.googleapis.com/v1/locations/global/workforcePools/my-wf-pool/allowedLocations", creds.send(:rab_endpoint_url)
  end

  def test_fetch_rab_locations_raises_on_500
    creds = DummyServiceAccount.new("test@test.com")
    
    stub_request(:get, creds.send(:rab_endpoint_url)).
      to_return(status: 503, body: "Service Unavailable")

    err = assert_raises Faraday::ServerError do
      creds.send(:fetch_rab_locations)
    end
    assert_equal 503, err.response[:status]
  end

  def test_fetch_rab_locations_raises_on_missing_encoded_locations
    creds = DummyServiceAccount.new("test@test.com")
    
    stub_request(:get, creds.send(:rab_endpoint_url)).
      to_return(status: 200, body: '{"locations": ["us-central1"]}', headers: {'Content-Type' => 'application/json'})

    err = assert_raises StandardError do
      creds.send(:fetch_rab_locations)
    end
    assert_includes err.message, "Received empty or invalid value"
  end

  def test_fetch_rab_locations_raises_on_non_retryable_error
    creds = DummyServiceAccount.new("test@test.com")
    
    stub_request(:get, creds.send(:rab_endpoint_url)).
      to_return(status: 403, body: "Forbidden")

    err = assert_raises StandardError do
      creds.send(:fetch_rab_locations)
    end
    assert_includes err.message, "HTTP 403"
  end
end
