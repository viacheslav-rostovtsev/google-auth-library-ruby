# frozen_string_literal: true

require "minitest/autorun"
require "timecop"
require "googleauth/rab_provider"
require "concurrent"
require "logger"

class RABProviderTest < Minitest::Test
  def setup
    @logger = Logger.new(StringIO.new)
  end

  def with_mock_clock(start_time = 1000.0)
    @mock_time = start_time
    test_instance = self
    
    Google::Auth::RABProvider.class_eval do
      alias_method :original_monotonic_now, :monotonic_now
      define_method(:monotonic_now) { test_instance.instance_variable_get(:@mock_time) }
    end
    
    Google::Auth::RetryPolicy.class_eval do
      alias_method :original_cur_time, :cur_time
      define_method(:cur_time) { test_instance.instance_variable_get(:@mock_time) }
    end

    yield
  ensure
    Google::Auth::RABProvider.class_eval do
      undef_method :monotonic_now
      alias_method :monotonic_now, :original_monotonic_now
    end
    Google::Auth::RetryPolicy.class_eval do
      undef_method :cur_time
      alias_method :cur_time, :original_cur_time
    end
  end

  def advance_time(seconds)
    @mock_time += seconds
  end

  def test_basic_fetch_and_cache
    with_mock_clock do
      calls = 0
      fetch_block = proc do
        calls += 1
        "0xA30"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      assert_nil provider.instance_variable_get(:@cached_value)
      
      val = provider.allowed_locations
      assert_equal "0xA30", val
      assert_equal 1, calls

      val2 = provider.allowed_locations
      assert_equal "0xA30", val2
      assert_equal 1, calls
    end
  end

  def test_thundering_herd_mitigation
    with_mock_clock do
      calls = Concurrent::AtomicFixnum.new(0)
      fetch_block = proc do
        calls.increment
        sleep 0.05
        "0xDEADBEEF"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      threads = Array.new(20) do
        Thread.new do
          provider.allowed_locations
        end
      end

      results = threads.map(&:value)
      assert_equal 20, results.compact.size
      assert results.all? { |r| r == "0xDEADBEEF" }
      
      assert_equal 1, calls.value
    end
  end

  def test_hard_expiry
    with_mock_clock do
      fetch_block = proc { "0xCACHE1" }
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      assert_equal "0xCACHE1", provider.allowed_locations

      advance_time((6 * 3600) + 60)
      
      provider.instance_variable_set(:@fetch_block, proc { "0xCACHE2" })
      assert_equal "0xCACHE2", provider.allowed_locations
    end
  end

  def test_soft_expiry_triggers_async_fetch
    with_mock_clock do
      calls = 0
      fetch_block = proc do
        calls += 1
        "0xNEW_VALUE_#{calls}"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      assert_equal "0xNEW_VALUE_1", provider.allowed_locations

      advance_time(5.5 * 3600)
      
      val = provider.allowed_locations
      assert_equal "0xNEW_VALUE_1", val

      provider.instance_variable_get(:@event).wait(1)

      assert_equal 2, calls
      assert_equal "0xNEW_VALUE_2", provider.instance_variable_get(:@cached_value)
    end
  end

  def test_non_retryable_error_cooldown
    with_mock_clock do
      calls = 0
      fetch_block = proc do
        calls += 1
        raise StandardError, "HTTP 403 Forbidden"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      assert_nil provider.allowed_locations
      assert_equal 1, calls

      cooldown_expire = provider.instance_variable_get(:@cooldown_expire_time)
      refute_nil cooldown_expire
      assert_equal @mock_time + 900, cooldown_expire

      assert_nil provider.allowed_locations
      assert_equal 1, calls

      advance_time(16 * 60)

      provider.instance_variable_set(:@fetch_block, proc {
        calls += 1
        "0xWORKED"
      })
      
      assert_equal "0xWORKED", provider.allowed_locations
      assert_equal 2, calls
      
      assert_nil provider.instance_variable_get(:@cooldown_expire_time)
    end
  end

  def test_slow_fetch_returns_nil_but_eventually_caches
    with_mock_clock do
      calls = 0
      finish_fetch = Concurrent::Event.new
      fetch_block = proc do
        calls += 1
        finish_fetch.wait(5)
        "0xSLOW"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      # Output initially nil because fetch is blocked on finish_fetch
      assert_nil provider.allowed_locations

      # Eventually finishes
      finish_fetch.set
      provider.instance_variable_get(:@event).wait(1)
      assert_equal "0xSLOW", provider.instance_variable_get(:@cached_value)
      assert_equal 1, calls
    end
  end
end
