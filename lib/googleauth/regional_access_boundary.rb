# frozen_string_literal: true

require "faraday"
require "json"
require "googleauth/base_client"
require "googleauth/rab_provider"

module Google
  module Auth
    # Mixin for Regional Access Boundaries logic.
    # Credentials classes include this module to gain access to the `x-allowed-locations` header.
    # @private
    module RegionalAccessBoundary
      # Applies the Regional Access Boundary location header if available.
      # @param a_hash [Hash] The headers hash to modify.
      # @param opts [Hash]  Optional. Options for the apply operation.
      # @return [Hash] The modified headers hash.
      def apply! a_hash, opts = {}
        # Allow the base credential to mutate the original hash directly
        super(a_hash, opts)

        auth_slice = { Google::Auth::BaseClient::AUTH_METADATA_KEY => a_hash[Google::Auth::BaseClient::AUTH_METADATA_KEY] }
        locations = rab_allowed_locations(auth_slice, opts)
        
        if locations
          logger&.debug { "Regional Access Boundary: Using RAB locations: #{locations}" }
          a_hash["x-allowed-locations"] = locations
        else
          logger&.debug { "Regional Access Boundary: No RAB locations returned from the provider." }
        end

        a_hash
      end

      # Returns the allowed locations hexadecimal string, or nil.
      # @param auth_headers_hash [Hash] The call headers including strictly authorization.
      # @param options [Hash] Options for the apply operation.
      # @return [String, nil]
      def rab_allowed_locations auth_headers_hash, options
        if !should_fetch_rab?(options)
          logger&.debug { "Regional Access Boundary: Skipping RAB fetch." }
          return nil
        end

        rab_provider&.allowed_locations(auth_headers_hash)
      end

      # Invalidate the cache and trigger a background refresh.
      # @return [void]
      def invalidate_rab_cache!
        logger&.debug { "Regional Access Boundary: Invalidating RAB cache." }
        rab_provider&.invalidate_cache!
      end

      private

      # @param options [Hash] Optional. Options for the apply operation.
      # @return [Boolean] Whether RAB fetch should happen.
      def should_fetch_rab? options = {}
        return false if options[:skip_rab]
        return false if respond_to?(:rab_disabled) && rab_disabled
        return false unless respond_to?(:rab_endpoint_url)
        !!rab_endpoint_url
      end

      # The RAB Provider instance for these credentials.
      # @return [Google::Auth::RABProvider]
      def rab_provider
        @rab_provider ||= Google::Auth::RABProvider.new(->(auth_headers = {}) { fetch_rab_locations(auth_headers) }, logger: logger)
      end

      # Memoized Faraday connection to preserve keep-alive.
      def rab_connection
        @rab_connection ||= Faraday.new(url: rab_endpoint_url) do |c|
          c.options.timeout = 10
          c.options.open_timeout = 5
          c.adapter Faraday.default_adapter
        end
      end

      # @param auth_headers [Hash] (optional) Options containing call_headers for authorization
      # @return [String, nil]
      # @raise [StandardError]
      def fetch_rab_locations auth_headers = {}
        return nil unless rab_endpoint_url

        logger&.debug { "RABProvider: Fetching locations from #{rab_endpoint_url}" }

        response = rab_connection.get do |req|
          req.headers[Google::Auth::BaseClient::AUTH_METADATA_KEY.to_s] = auth_headers[Google::Auth::BaseClient::AUTH_METADATA_KEY]
        end

        logger&.debug { "RABProvider: Received HTTP #{response.status} from IAM endpoint" }

        if response.status >= 500
          logger&.debug { "RABProvider: Server error: #{response.status}\n#{response.body}" }
          raise Faraday::ServerError.new("Server error", {status: response.status, body: response.body})
        elsif response.status >= 400
          logger&.debug { "RABProvider: Client error: #{response.status}\n#{response.body}" }
          raise StandardError, "HTTP #{response.status}: #{response.body}"
        end

        json = JSON.parse(response.body)
        locations = json["encodedLocations"]
        if locations.nil? || locations.to_s.empty?
          logger&.debug { "RABProvider: Received empty or invalid value from the endpoint" }
          raise StandardError, "Received empty or invalid value from the endpoint"
        end

        locations
      rescue JSON::ParserError => e
        logger&.debug { "RABProvider: JSON parsing failed: #{e.message}" }
        raise StandardError, "JSON parsing failed: #{e.message}"
      end
    end
  end
end
