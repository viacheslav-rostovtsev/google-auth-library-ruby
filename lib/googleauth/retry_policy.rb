# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

module Google
  module Auth
    ##
    # Google Auth retry policy base class.
    # Handles exponential backoff with jitter.
    #
    class RetryPolicy
      # @return [Numeric] Default initial delay in seconds.
      DEFAULT_INITIAL_DELAY = 1
      private_constant :DEFAULT_INITIAL_DELAY
      # @return [Numeric] Default maximum delay in seconds.
      DEFAULT_MAX_DELAY = 15
      private_constant :DEFAULT_MAX_DELAY
      # @return [Numeric] Default delay scaling factor for subsequent retry attempts.
      DEFAULT_MULTIPLIER = 1.3
      private_constant :DEFAULT_MULTIPLIER
      # @return [Array<Integer, Class>] Default list of retryable HTTP status codes or Exception classes.
      DEFAULT_RETRY_CODES = [500, 502, 503, 504].freeze
      private_constant :DEFAULT_RETRY_CODES
      # @return [Numeric] Default timeout threshold value in seconds.
      DEFAULT_TIMEOUT = 60 # 1 minute
      private_constant :DEFAULT_TIMEOUT
      # @return [Numeric] Default random jitter added to delay in seconds.
      DEFAULT_JITTER = 1.0
      private_constant :DEFAULT_JITTER

      ##
      # Create new Google::Auth::RetryPolicy instance.
      #
      # @param initial_delay [Numeric] Initial delay in seconds.
      # @param max_delay [Numeric] Maximum delay in seconds.
      # @param multiplier [Numeric] The delay scaling factor for each subsequent retry attempt.
      # @param retry_codes [Array<Integer, Class>] List of retryable HTTP status codes or Exception classes.
      # @param timeout [Numeric] Timeout threshold value in seconds.
      # @param jitter [Numeric] Random jitter added to the delay in seconds.
      #
      def initialize initial_delay: nil, max_delay: nil, multiplier: nil, retry_codes: nil, timeout: nil, jitter: nil
        raise ArgumentError, "jitter cannot be negative" if jitter&.negative?

        @initial_delay = initial_delay
        @max_delay = max_delay
        @multiplier = multiplier
        @retry_codes = retry_codes
        @timeout = timeout
        @jitter = jitter
        start!
      end

      # @return [Numeric] Initial delay in seconds.
      def initial_delay
        @initial_delay || DEFAULT_INITIAL_DELAY
      end

      # @return [Numeric] Maximum delay in seconds.
      def max_delay
        @max_delay || DEFAULT_MAX_DELAY
      end

      # @return [Numeric] The delay scaling factor for each subsequent retry attempt.
      def multiplier
        @multiplier || DEFAULT_MULTIPLIER
      end

      # @return [Array<Integer, Class>] List of retryable HTTP errors or exceptions.
      def retry_codes
        @retry_codes || DEFAULT_RETRY_CODES
      end

      # @return [Numeric] Timeout threshold value in seconds.
      def timeout
        @timeout || DEFAULT_TIMEOUT
      end

      # @return [Numeric] Random jitter added to the delay in seconds.
      def jitter
        @jitter || DEFAULT_JITTER
      end

      ##
      # Returns a duplicate in a non-executing state, i.e. with the deadline
      # and current delay reset.
      #
      # @return [RetryPolicy]
      #
      def dup
        RetryPolicy.new initial_delay: @initial_delay,
                        max_delay: @max_delay,
                        multiplier: @multiplier,
                        retry_codes: @retry_codes,
                        timeout: @timeout,
                        jitter: @jitter
      end

      ##
      # Perform delay if and only if retriable.
      #
      # If positional argument `error_or_status` is provided, the retriable logic uses
      # `retry_codes`. Otherwise, `timeout` is used.
      #
      # @param error_or_status [Exception, Integer, nil] The error or HTTP status code.
      # @return [Boolean] Whether the delay was executed.
      #
      def call error_or_status = nil
        should_retry = error_or_status.nil? ? retry_with_deadline? : retry_error?(error_or_status)
        return false unless should_retry
        perform_delay!
      end
      alias perform_delay call

      ##
      # Perform delay with jitter.
      #
      # @return [Boolean] Whether the delay was executed.
      #
      def perform_delay!
        delay!
        increment_delay!
        @perform_delay_count += 1
        true
      end

      ##
      # Current base delay value in seconds (before jitter is added for the current sleep).
      #
      # @return [Numeric] Time delay in seconds.
      #
      def delay
        @delay
      end

      ##
      # Current number of times the delay has been performed
      #
      # @return [Integer]
      #
      def perform_delay_count
        @perform_delay_count
      end

      ##
      # Start tracking the deadline and delay by initializing those values.
      #
      # @param mock_delay [boolean,Proc] if truthy, delays are "mocked"
      #
      def start! mock_delay: false
        @mock_time = mock_delay ? (Process.clock_gettime Process::CLOCK_MONOTONIC rescue 0) : nil
        @mock_delay_callback = mock_delay.respond_to?(:call) ? mock_delay : nil
        @deadline = cur_time + timeout
        @delay = initial_delay
        @perform_delay_count = 0
        self
      end

      ##
      # @private
      # @return [Boolean] Whether this error should be retried based on deadline.
      #
      def retry_error? error_or_status
        return false unless retry_with_deadline?

        retry_codes.any? do |code|
          if code.is_a?(Class) && error_or_status.is_a?(Exception)
            error_or_status.is_a? code
          elsif error_or_status.respond_to? :response_status
            error_or_status.response_status == code
          else
            error_or_status == code
          end
        end
      end

      # @private Equality test
      def eql? other
        other.is_a?(RetryPolicy) &&
          other.initial_delay == initial_delay &&
          other.max_delay == max_delay &&
          other.multiplier == multiplier &&
          other.retry_codes == retry_codes &&
          other.timeout == timeout &&
          other.jitter == jitter
      end
      alias == eql?

      # @private Hash code
      def hash
        [initial_delay, max_delay, multiplier, retry_codes, timeout, jitter].hash
      end

      private

      # @private
      # @return [Boolean] Whether this policy should be retried based on the deadline.
      def retry_with_deadline?
        deadline > cur_time
      end

      # @private
      # Perform the currently calculated delay, adding a jitter.
      #
      # @return [Numeric] The performed delay.
      def delay!
        delay_to_perform = [delay + Kernel.rand(0.0..jitter), max_delay].min
        if @mock_time
          @mock_time += delay_to_perform
          @mock_delay_callback&.call delay_to_perform
        else
          Kernel.sleep delay_to_perform
        end
      end

      # @private
      # @return [Numeric] The new delay (sans jitter) in seconds.
      def increment_delay!
        @delay = [delay * multiplier, max_delay].min
      end

      # @private
      # @return [Numeric] The deadline for timeout-based policies.
      def deadline
        @deadline
      end

      # @private
      # Mockable way to get time.
      def cur_time
        @mock_time || Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end
    end
  end
end
