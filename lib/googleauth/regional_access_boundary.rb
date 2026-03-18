# frozen_string_literal: true

require "faraday"
require "json"
require "googleauth/rab_provider"

module Google
  module Auth
    # Mixin for Regional Access Boundaries logic.
    # Credentials classes include this module to gain access to the `x-allowed-locations` header.
    # @private
    module RegionalAccessBoundary
      # Returns the allowed locations hexadecimal string, or nil.
      # @return [String, nil]
      def rab_allowed_locations
        return nil unless rab_enabled?
        rab_provider&.allowed_locations
      end

      # Invalidate the cache and trigger a background refresh.
      # @return [void]
      def invalidate_rab_cache!
        rab_provider&.invalidate_cache!
      end

      private

      # @return [Boolean] Check if RAB should be enabled based on credentials state.
      def rab_enabled?
        !!rab_endpoint_url
      end

      # The RAB Provider instance for these credentials.
      # @return [Google::Auth::RABProvider]
      def rab_provider
        @rab_provider ||= Google::Auth::RABProvider.new(-> { fetch_rab_locations }, logger: logger)
      end

      # @return [String, nil]
      # @raise [StandardError]
      def fetch_rab_locations
        url = rab_endpoint_url
        return nil unless url

        token = nil
        if respond_to?(:client) && client.respond_to?(:access_token)
          token = client.access_token
        elsif respond_to?(:access_token)
          token = access_token
        end

        # We must have a valid token to fetch
        raise StandardError, "Missing access token for RAB lookup" unless token

        connection = Faraday.new(url: url) do |c|
          c.options.timeout = 10
          c.options.open_timeout = 5
          c.adapter Faraday.default_adapter
        end

        logger&.debug { "RABProvider: Fetching locations from #{url}" }

        response = connection.get do |req|
          req.headers["Authorization"] = "Bearer #{token}"
        end

        logger&.debug { "RABProvider: Received HTTP #{response.status} from IAM endpoint" }

        if response.status >= 500
          raise Faraday::ServerError.new("Server error", {status: response.status, body: response.body})
        elsif response.status >= 400
          raise StandardError, "HTTP #{response.status}: #{response.body}"
        end

        json = JSON.parse(response.body)
        locations = json["encodedLocations"]
        if locations.nil? || locations.to_s.empty?
          raise StandardError, "Received empty or invalid value from the endpoint"
        end

        locations
      rescue JSON::ParserError => e
        raise StandardError, "JSON parsing failed: #{e.message}"
      rescue Faraday::Error => e
        # Raise it passing status up to RABProvider if any
        raise e
      end

      # Extracts the RAB endpoint URL based on credential type and properties.
      # @return [String, nil]
      def rab_endpoint_url
        ancestors = self.class.ancestors.map(&:name)

        if ancestors.include?("Google::Auth::ServiceAccountCredentials") || ancestors.include?("Google::Auth::ServiceAccountJwtHeaderCredentials")
          email = respond_to?(:issuer) && issuer ? issuer : nil
          if email.nil? && respond_to?(:client) && client.respond_to?(:issuer)
            email = client.issuer
          end
          return "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/#{email}/allowedLocations" if email
        elsif ancestors.include?("Google::Auth::ImpersonatedServiceAccountCredentials")
          if respond_to?(:target_principal) && target_principal
            return "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/#{target_principal}/allowedLocations"
          end
        elsif ancestors.include?("Google::Auth::GCECredentials")
          email = gce_service_account_email
          return "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/#{email}/allowedLocations" if email
        elsif ancestors.include?("Google::Auth::ExternalAccount::BaseCredentials")
          aud = respond_to?(:audience) && audience ? audience.to_s : nil
          if aud
            if aud =~ %r{//iam\.googleapis\.com/projects/([^/]+)/locations/global/workloadIdentityPools/([^/]+)/providers/([^/]+)}
              project_id = Regexp.last_match(1)
              pool_id = Regexp.last_match(2)
              return "https://iamcredentials.googleapis.com/v1/projects/#{project_id}/locations/global/workloadIdentityPools/#{pool_id}/allowedLocations"
            elsif aud =~ %r{//iam\.googleapis\.com/locations/global/workforcePools/([^/]+)/providers/([^/]+)}
              pool_id = Regexp.last_match(1)
              return "https://iamcredentials.googleapis.com/v1/locations/global/workforcePools/#{pool_id}/allowedLocations"
            end
          end
        end
        nil
      end

      # @return [String, nil]
      def gce_service_account_email
        @gce_service_account_email ||= begin
          url = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email"
          connection = Faraday.new(url: url) do |c|
            c.options.timeout = 2
            c.options.open_timeout = 1
            c.adapter Faraday.default_adapter
          end
          response = connection.get do |req|
            req.headers["Metadata-Flavor"] = "Google"
          end
          if response.success?
            response.body.strip
          else
            nil
          end
        rescue StandardError
          nil
        end
      end
    end
  end
end
