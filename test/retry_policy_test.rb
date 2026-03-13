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

require "helper"
require "googleauth/retry_policy"

class FakeStatusError < StandardError
  attr_reader :response_status

  def initialize status
    @response_status = status
    super()
  end
end

class TestRetryableError < StandardError; end
class TestNonRetryableError < StandardError; end

# rubocop:disable Metrics/BlockLength
describe Google::Auth::RetryPolicy do
  describe "#initialize" do
    it "initializes with overridden values" do
      retry_policy = Google::Auth::RetryPolicy.new(
        initial_delay: 2, max_delay: 20, multiplier: 1.7,
        retry_codes: [429], timeout: 600, jitter: 0
      )
      _(retry_policy.initial_delay).must_equal 2
      _(retry_policy.max_delay).must_equal 20
      _(retry_policy.multiplier).must_equal 1.7
      _(retry_policy.retry_codes).must_equal [429]
      _(retry_policy.timeout).must_equal 600
      _(retry_policy.jitter).must_equal 0
    end

    it "raises argument error if jitter is negative" do
      expect do
        Google::Auth::RetryPolicy.new jitter: -1.0
      end.must_raise ArgumentError
    end
  end

  describe "#perform_delay!" do
    it "increments delay" do
      retry_policy = Google::Auth::RetryPolicy.new initial_delay: 1, max_delay: 5, multiplier: 1.3, jitter: 0
      retry_policy.start! mock_delay: true
      retry_policy.perform_delay!
      _(retry_policy.delay).wont_equal retry_policy.initial_delay
      _(retry_policy.delay).must_equal 1.3
    end

    it "caps at max_delay limit" do
      retry_policy = Google::Auth::RetryPolicy.new initial_delay: 10, max_delay: 12, multiplier: 1.5, jitter: 0
      retry_policy.start! mock_delay: true
      retry_policy.perform_delay!
      _(retry_policy.delay).must_equal 12
    end
  end

  describe "#perform_delay" do
    it "retries using common logic" do
      retry_policy = Google::Auth::RetryPolicy.new initial_delay: 3, max_delay: 10, multiplier: 2, jitter: 0
      retry_policy.define_singleton_method :retry_with_deadline? do
        true
      end
      retry_policy.start! mock_delay: true
      retry_policy.perform_delay
      _(retry_policy.delay).must_equal 6
    end

    it "retries using error logic" do
      retry_policy = Google::Auth::RetryPolicy.new initial_delay: 5, max_delay: 30, multiplier: 3, jitter: 0
      retry_policy.define_singleton_method :retry_error? do |_error|
        true
      end
      retry_policy.start! mock_delay: true
      retry_policy.perform_delay
      _(retry_policy.delay).must_equal 15
    end
  end

  describe "deadline initialization" do
    it "sets deadline correctly" do
      Process.stub :clock_gettime, 123_456_789.0 do
        retry_policy = Google::Auth::RetryPolicy.new timeout: 10, jitter: 0
        _(retry_policy.send(:deadline)).must_equal 123_456_799.0
      end
    end
  end

  describe "jitter" do
    it "adds jitter to base delay" do
      retry_policy = Google::Auth::RetryPolicy.new initial_delay: 5, max_delay: 10, multiplier: 2, jitter: 2.0

      delays_performed = []
      retry_policy.start! mock_delay: ->(d) { delays_performed << d }

      Kernel.stub :rand, 1.5 do
        retry_policy.perform_delay!
      end

      # base delay = 5, rand = 1.5, actual = 6.5
      _(delays_performed.first).must_equal 6.5
      # internal state should remain deterministic
      _(retry_policy.delay).must_equal 10
    end

    it "respects max_delay when adding jitter" do
      retry_policy = Google::Auth::RetryPolicy.new initial_delay: 5, max_delay: 6, multiplier: 2, jitter: 2.0

      delays_performed = []
      retry_policy.start! mock_delay: ->(d) { delays_performed << d }

      Kernel.stub :rand, 2.0 do
        retry_policy.perform_delay!
      end

      # base delay is 5, rand is 2.0 = 7.0, capped at max_delay of 6
      _(delays_performed.first).must_equal 6

      Kernel.stub :rand, 2.0 do
        retry_policy.perform_delay!
      end

      # internal state is now 10, rand is 2.0 = 12.0, capped at max_delay of 6
      _(delays_performed.last).must_equal 6
    end
  end

  describe "#retry_error?" do
    it "handles standard HTTP status codes" do
      retry_policy = Google::Auth::RetryPolicy.new retry_codes: [500, 502, 503, 504], timeout: 600

      _(retry_policy.send(:retry_error?, 500)).must_equal true
      _(retry_policy.send(:retry_error?, 503)).must_equal true
      _(retry_policy.send(:retry_error?, 400)).must_equal false
      _(retry_policy.send(:retry_error?, 404)).must_equal false
    end

    it "handles objects with response_status" do
      retry_policy = Google::Auth::RetryPolicy.new retry_codes: [500, 502, 503, 504], timeout: 600

      _(retry_policy.send(:retry_error?, FakeStatusError.new(502))).must_equal true
      _(retry_policy.send(:retry_error?, FakeStatusError.new(401))).must_equal false
    end

    it "handles exception classes" do
      retry_policy = Google::Auth::RetryPolicy.new retry_codes: [TestRetryableError], timeout: 600

      _(retry_policy.send(:retry_error?, TestRetryableError.new)).must_equal true
      _(retry_policy.send(:retry_error?, TestNonRetryableError.new)).must_equal false
      _(retry_policy.send(:retry_error?, StandardError.new)).must_equal false
    end
  end
end
# rubocop:enable Metrics/BlockLength
