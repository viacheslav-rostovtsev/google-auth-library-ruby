# Copyright 2026 Google, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

module Google
  module Auth
    # Mixin for credentials that support Regional Access Boundaries (RAB).
    # This module intercepts the `#apply!` method to asynchronously fetch
    # and attach the `x-allowed-locations` header to outgoing requests.
    module RegionalAccessBoundary
      # @private
      # The header key to attach the RAB allowed locations to.
      RAB_HEADER_KEY = "x-allowed-locations".freeze
      private_constant :RAB_HEADER_KEY

      # @private
      # Hard expiry duration for a valid RAB token (6 hours).
      TTL_SECONDS = 6 * 3600
      private_constant :TTL_SECONDS

      # @private
      # Soft expiry window (1 hour before hard expiry).
      TTL_GRACE_PERIOD_SECONDS = 3600
      private_constant :TTL_GRACE_PERIOD_SECONDS

      # @private
      # Grace delay for outgoing requests when cache is empty (100ms).
      EMPTY_CACHE_GRACE_DELAY_SECONDS = 0.1
      private_constant :EMPTY_CACHE_GRACE_DELAY_SECONDS

      # @private
      # Initial cooldown duration in seconds (15 minutes).
      INITIAL_LOOKUP_COOLDOWN_SECONDS = 900
      private_constant :INITIAL_LOOKUP_COOLDOWN_SECONDS

      # Intercepts the base `apply!` method to inject RAB logic.
      # If the cached RAB token is valid, it attaches the `x-allowed-locations` header.
      # If the cache is empty or stale, it triggers a background refresh.
      #
      # @param a_hash [Hash] The hash to which the authentication headers and RAB header will be attached.
      # @param opts [Hash] Options for the apply method.
      # @option opts [Boolean] :skip_regional_access_boundary If true, skips RAB retrieval and header attachment.
      # @return [String] The authentication token.
      def apply! a_hash, opts = {}
        # Execute base authentication logic (fetching token).
        res = super a_hash, opts

        # Skip RAB logic if explicitly requested.
        return res if opts[:skip_regional_access_boundary]

        rab_state
        return res if rab_in_cooldown?

        handle_rab_refresh

        attach_rab_header a_hash

        res
      end

      # Clears the RAB cache and cooldown state, and triggers an immediate background refresh.
      # This is meant to be called by the transport layer when a stale RAB error is detected.
      #
      # @return [void]
      def invalidate_regional_access_boundary!
        rab_state
        @rab_mutex.synchronize do
          @rab_cache = nil
          @rab_hard_expiry = nil
          @rab_cooldown_expiry = nil
          @rab_current_cooldown_duration = INITIAL_LOOKUP_COOLDOWN_SECONDS

          trigger_fetch_locked unless @rab_in_flight
        end
      end

      private

      # Checks if the RAB background lookup is currently in a cooldown state due to failures.
      #
      # @private
      # @return [Boolean] true if currently in a cooldown period, false otherwise.
      def rab_in_cooldown?
        @rab_cooldown_expiry && Time.now.utc < @rab_cooldown_expiry
      end

      # Handles cache evaluation and triggers a background refresh if the cache
      # is empty, past hard expiry, or within the soft expiry grace period.
      # Blocks for up to 100ms if the cache is completely empty to wait for a fetch.
      #
      # @private
      # @return [void]
      def handle_rab_refresh
        trigger_fetch = false
        wait_for_fetch = false
        now = Time.now.utc

        @rab_mutex.synchronize do
          if @rab_cache.nil? || (@rab_hard_expiry && now >= @rab_hard_expiry)
            trigger_fetch = true unless @rab_in_flight
            wait_for_fetch = true
          elsif @rab_hard_expiry && now >= (@rab_hard_expiry - TTL_GRACE_PERIOD_SECONDS)
            trigger_fetch = true unless @rab_in_flight
          end

          trigger_fetch_locked if trigger_fetch
          @rab_cv.wait @rab_mutex, EMPTY_CACHE_GRACE_DELAY_SECONDS if wait_for_fetch && @rab_in_flight
        end
      end

      # Triggers the async fetch thread and marks the lookup as in-flight.
      # Must be called within a `@rab_mutex.synchronize` block.
      #
      # @private
      # @return [void]
      def trigger_fetch_locked
        @rab_in_flight = true
        fetch_regional_access_boundary_async
      end

      # Attaches the `x-allowed-locations` header to the provided hash if a valid
      # cached RAB token is present and not hard-expired.
      #
      # @private
      # @param a_hash [Hash] The hash to attach the header to.
      # @return [void]
      def attach_rab_header a_hash
        @rab_mutex.synchronize do
          if @rab_cache && (!@rab_hard_expiry || Time.now.utc < @rab_hard_expiry) && !@rab_cache.empty?
            a_hash[RAB_HEADER_KEY] = @rab_cache
          end
        end
      end

      # Lazily initializes the state variables and synchronization primitives required for RAB logic.
      # Uses double-checked locking to ensure thread safety during initialization.
      #
      # @private
      # @return [void]
      def rab_state
        return if defined?(@rab_mutex) && @rab_mutex

        @rab_init_mutex ||= Mutex.new
        @rab_init_mutex.synchronize do
          return if @rab_mutex
          # @type [String, nil]
          @rab_cache = nil
          @rab_hard_expiry = nil
          @rab_mutex = Mutex.new
          @rab_cv = ConditionVariable.new
          @rab_cooldown_expiry = nil
          @rab_current_cooldown_duration = INITIAL_LOOKUP_COOLDOWN_SECONDS
          @rab_in_flight = false
        end
      end

      # Asynchronously fetches the RAB token.
      # Implementation is stubbed out for Phase 2.
      #
      # @private
      # @return [Thread] The background thread performing the fetch.
      def fetch_regional_access_boundary_async
        Thread.new do
          begin
            # Phase 2 implementation will go here
          ensure
            @rab_mutex.synchronize do
              @rab_in_flight = false
              @rab_cv.broadcast
            end
          end
        end
      end
    end
  end
end
