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
      # @param options [Hash] (optional) Options for the fetch operation
      # @return [String, nil]
      def rab_allowed_locations options = {}
        return nil unless rab_enabled? options
        rab_provider&.allowed_locations
      end

      # Invalidate the cache and trigger a background refresh.
      # @return [void]
      def invalidate_rab_cache!
        rab_provider&.invalidate_cache!
      end

      private

      # @param options [Hash] (optional) Options for the fetch operation
      # @return [Boolean] Check if RAB should be enabled based on credentials state.
      def rab_enabled? options = {}
        return false if instance_variable_defined?(:@rab_disabled) && @rab_disabled
        return false if options[:skip_rab]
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
    end
  end
end
