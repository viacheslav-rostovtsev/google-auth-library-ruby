# frozen_string_literal: true

require "concurrent"
require "googleauth/retry_policy"
require "socket"
require "timeout"

module Google
  module Auth
    # Provides the Regional Access Boundaries (RAB) cached locations to credentials.
    # Handles caching, soft/hard expiry, cooldown logic, and synchronizing background fetches.
    # @private
    class RABProvider
      # @return [Numeric] Hard expiry of the cached RAB value (6 hours).
      HARD_EXPIRY_SECONDS = 6 * 3600
      # @return [Numeric] Soft expiry grace period before hard expiry (1 hour).
      TTL_GRACE_PERIOD_SECONDS = 3600
      # @return [Numeric] Initial cooldown duration for non-retryable errors (15 minutes).
      INITIAL_LOOKUP_COOLDOWN_SECONDS = 900
      # @return [Numeric] Maximum cooldown duration for non-retryable errors (6 hours).
      MAX_LOOKUP_COOLDOWN_SECONDS = 21600
      # @return [Numeric] Maximum wait time for an empty-cache request before proceeding (100ms).
      WAIT_TIMEOUT_SECONDS = 0.1
      # @return [Numeric] Timeout threshold for retryable lookup errors.
      MAX_LOOKUP_RETRY_TIMEOUT_SECONDS = 60

      # @return [Array<Class, Integer>] Default retryable errors for network failures.
      # We rely on `Google::Auth::RetryPolicy`'s ability to handle mixed arrays of exceptions and status codes.
      RETRYABLE_EXCEPTIONS = [
        SocketError,
        Errno::ECONNRESET,
        Timeout::Error,
        500, 502, 503, 504
      ].freeze

      # Initialize the RAB provider.
      # @param fetch_block [Proc] Execution block that fetches the allowed locations encoded string.
      # @param logger [Logger, nil] Logger instance to record diagnostic information.
      def initialize fetch_block, logger: nil
        @mutex = Mutex.new
        @event = Concurrent::Event.new
        @event.set # Initially set since no fetch is in progress
        @fetch_block = fetch_block
        @logger = logger

        @cached_value = nil
        @expire_time = nil
        @cooldown_expire_time = nil
        @current_cooldown = INITIAL_LOOKUP_COOLDOWN_SECONDS
        @in_flight = false
      end

      # Returns the allowed locations hexadecimal string, or nil if none is available
      # @param options [Hash] (optional) Options for the fetch operation
      # @return [String, nil] The encoded locations, or nil.
      def allowed_locations options = {}
        now = read_monotonic_now

        cached = @cached_value
        expire = @expire_time

        # Soft refresh trigger
        if cached && expire && now < expire
          if now > (expire - TTL_GRACE_PERIOD_SECONDS)
            @mutex.synchronize do
              trigger_background_fetch_locked(options) if can_fetch_locked?(now)
            end
          end
          return cached
        end

        # Check whether we're in cooldown (fetching blocked)
        cooldown_expire = @cooldown_expire_time
        return nil if cooldown_expire && now < cooldown_expire

        @mutex.synchronize do
          trigger_background_fetch_locked(options) if can_fetch_locked?(now)
        end

        # Wait up to 100ms for the fetch to complete
        @event.wait(WAIT_TIMEOUT_SECONDS)

        cached_after = @cached_value
        expire_after = @expire_time
        now_after = read_monotonic_now

        # Check if the fetch completed and the cache is still valid
        if cached_after && expire_after && now_after < expire_after
          return cached_after
        end

        nil
      end

      # Invalidate the cache explicitly, ignoring current expiry and triggering a new lookup.
      # Safe to call concurrently. Resets cooldowns and existing cached values.
      # @return [void]
      def invalidate_cache!
        @mutex.synchronize do
          @logger&.debug { "RABProvider: Cache invalidation triggered." }
          @cached_value = nil
          @expire_time = nil
          @cooldown_expire_time = nil
          @current_cooldown = INITIAL_LOOKUP_COOLDOWN_SECONDS
        end

        now = read_monotonic_now
        @mutex.synchronize do
          trigger_background_fetch_locked if can_fetch_locked?(now)
        end
      end

      private

      # Checks if a background fetch can be triggered without acquiring a lock.
      # The caller MUST hold @mutex.
      # @param now [Float] Current monotonic time.
      # @return [Boolean] true if a fetch can be started, false otherwise.
      def can_fetch_locked? now
        return false if @in_flight
        return false if @cooldown_expire_time && now < @cooldown_expire_time
        true
      end

      # Triggers the background fetch logic within a Concurrent future.
      # The caller MUST hold @mutex.
      # @param options [Hash] (optional) Options for the fetch operation
      # @return [void]
      def trigger_background_fetch_locked options = {}
        @in_flight = true
        @event.reset # Reset the event so threads wait on it
        @logger&.debug { "RABProvider: Background fetch triggered." }

        Concurrent::Promises.future do
          perform_fetch(options)
        end
      end

      # Core looping logic for the background execution.
      # Uses RetryPolicy to loop retries for retryable network errors, backs off,
      # sets the global state variables inside @mutex upon completion, and
      # calculates cooldowns for non-retryable errors. Signals waiters via @event upon completion.
      # @param options [Hash] (optional) Options for the fetch operation
      # @return [void]
      def perform_fetch options = {}
        retry_policy = Google::Auth::RetryPolicy.new(
          initial_delay: 1,
          multiplier: 2,
          max_delay: 16,
          jitter: 1.0,
          timeout: MAX_LOOKUP_RETRY_TIMEOUT_SECONDS,
          retry_codes: RETRYABLE_EXCEPTIONS
        )

        # Enter the retry loop
        loop do
          begin
            new_value = @fetch_block.call(options)

            # Check validity. "If the JSON parser returns an error, missing encodedLocations, missing Locations... trigger the cooldown."
            # In Phase 2, the fetch_block handles JSON parsing and returning the encodedLocations string.
            # If it's empty, we treat it as an error because locations must be retrieved.
            if new_value.nil? || new_value.empty?
              handle_non_retryable_error "Received empty or invalid value from the endpoint"
              break
            end

            @mutex.synchronize do
              @cached_value = new_value
              now = read_monotonic_now
              @expire_time = now + HARD_EXPIRY_SECONDS
              @cooldown_expire_time = nil
              @current_cooldown = INITIAL_LOOKUP_COOLDOWN_SECONDS
              @logger&.debug { "RABProvider: Background fetch completed successfully. Cached rule: #{@cached_value}" }
            end
            break
          rescue StandardError => e
            if retry_policy.call(e)
              @logger&.debug do
                "RABProvider: Background fetch encountered a retryable error: #{e.class} - #{e.message}. Retrying."
              end
            else
              handle_non_retryable_error e.message
              break
            end
          end
        end
      ensure
        @mutex.synchronize do
          @in_flight = false
          @event.set # Signal to any waiters
        end
      end

      # Computes and sets current state to cooldown mode after a non-retryable fetch error,
      # implementing a capped exponential backoff logic for future lookups.
      # @param message [String] The error message that caused the failure.
      # @return [void]
      def handle_non_retryable_error message
        @mutex.synchronize do
          @logger&.debug do
            "RABProvider: Background fetch encountered a non-retryable error (#{message}). Triggering cooldown."
          end
          @cached_value = nil
          @expire_time = nil

          now = read_monotonic_now
          @cooldown_expire_time = now + @current_cooldown

          next_cooldown = @current_cooldown * 2
          @current_cooldown = [next_cooldown, MAX_LOOKUP_COOLDOWN_SECONDS].min
        end
      end

      # Wrapper around the system monotonic clock.
      # Used throughout the class to decouple from the global System clock for easier mock testing.
      # @return [Float] The current monotonic time in seconds.
      def read_monotonic_now
        Process.clock_gettime Process::CLOCK_MONOTONIC
      end
    end
  end
end
