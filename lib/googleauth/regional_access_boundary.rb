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
      # Applies the Regional Access Boundary location header if available.
      # This method is intended to wrap the credential's existing apply! method via prepend.
      # @param a_hash [Hash] The headers hash to modify.
      # @param opts [Hash]  Optional. Options for the apply operation.
      # @return [Hash] The modified headers hash.
      def apply! a_hash, opts = {}
        super(a_hash, opts)

        locations = rab_allowed_locations(opts.merge(call_headers: a_hash))
        if locations
          # Use string key for HTTP header consistency
          a_hash["x-allowed-locations"] = locations
        end

        a_hash
      end

      # Returns the allowed locations hexadecimal string, or nil.
      # @param options [Hash] (optional) Options for the fetch operation.
      # @return [String, nil]
      def rab_allowed_locations options = {}
        return nil unless should_fetch_rab? options
        rab_provider&.allowed_locations(options)
      end

      # Invalidate the cache and trigger a background refresh.
      # @return [void]
      def invalidate_rab_cache!
        rab_provider&.invalidate_cache!
      end

      private

      # @param options [Hash] Optional. Options for the fetch operation.
      # @return [Boolean] Whether RAB fetch should happen.
      def should_fetch_rab? options = {}
        return false if options[:skip_rab]
        return false if respond_to?(:rab_disabled) && rab_disabled
        !!rab_endpoint_url
      end

      # The RAB Provider instance for these credentials.
      # @return [Google::Auth::RABProvider]
      def rab_provider
        @rab_provider ||= Google::Auth::RABProvider.new(->(opts = {}) { fetch_rab_locations(opts) }, logger: logger)
      end

      # @param options [Hash] (optional) Options containing call_headers for authorization
      # @return [String, nil]
      # @raise [StandardError]
      def fetch_rab_locations options = {}
        url = rab_endpoint_url
        return nil unless url

        call_headers = options[:call_headers] || {}

        has_auth = call_headers.key?(:authorization) || call_headers.key?("Authorization") || call_headers.key?("authorization")
        unless has_auth
          token = nil
          if respond_to?(:client) && client.respond_to?(:access_token)
            token = client.access_token
          elsif respond_to?(:access_token)
            token = access_token
          end
          raise StandardError, "Missing access token for RAB lookup" unless token
          call_headers = { authorization: "Bearer #{token}" }
        end

        connection = Faraday.new(url: url) do |c|
          c.options.timeout = 10
          c.options.open_timeout = 5
          c.adapter Faraday.default_adapter
        end

        logger&.debug { "RABProvider: Fetching locations from #{url}" }

        response = connection.get do |req|
          call_headers.each { |k, v| req.headers[k.to_s] = v }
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
        raise
      end
    end
  end
end
