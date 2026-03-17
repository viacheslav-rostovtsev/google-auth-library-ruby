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
      alias_method :original_read_monotonic_now, :read_monotonic_now
      define_method(:read_monotonic_now) { test_instance.instance_variable_get(:@mock_time) }
    end
    
    Google::Auth::RetryPolicy.class_eval do
      alias_method :original_cur_time, :cur_time
      define_method(:cur_time) { test_instance.instance_variable_get(:@mock_time) }

      alias_method :original_delay!, :delay!
      define_method(:delay!) do
        test_instance.advance_time(delay)
      end
    end

    yield
  ensure
    Google::Auth::RABProvider.class_eval do
      undef_method :read_monotonic_now
      alias_method :read_monotonic_now, :original_read_monotonic_now
    end
    Google::Auth::RetryPolicy.class_eval do
      undef_method :cur_time
      alias_method :cur_time, :original_cur_time

      undef_method :delay!
      alias_method :delay!, :original_delay!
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
        "0xCACHED"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      assert_nil provider.instance_variable_get(:@cached_value)
      
      val = provider.allowed_locations
      assert_equal "0xCACHED", val
      assert_equal 1, calls

      val2 = provider.allowed_locations
      assert_equal "0xCACHED", val2
      assert_equal 1, calls
    end
  end

  def test_thundering_herd_mitigation
    with_mock_clock do
      calls = Concurrent::AtomicFixnum.new(0)
      fetch_block = proc do
        calls.increment
        sleep 0.05
        "0xCACHED"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      threads = Array.new(20) do
        Thread.new do
          provider.allowed_locations
        end
      end

      results = threads.map(&:value)
      assert_equal 20, results.compact.size
      assert results.all? { |r| r == "0xCACHED" }
      
      assert_equal 1, calls.value
    end
  end

  def test_hard_expiry
    with_mock_clock do
      calls = 0
      fetch_block = proc do
        calls += 1
        "0xCACHED_#{calls}"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      assert_equal "0xCACHED_1", provider.allowed_locations

      # Advance past the hard expiry threshold
      advance_time(Google::Auth::RABProvider::HARD_EXPIRY_SECONDS + 60)
      
      assert_equal "0xCACHED_2", provider.allowed_locations
    end
  end

  def test_soft_expiry_triggers_async_fetch
    with_mock_clock do
      calls = 0
      fetch_block = proc do
        calls += 1
        "0xCACHED_#{calls}"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      assert_equal "0xCACHED_1", provider.allowed_locations

      # Advance into the soft expiry grace period
      advance_time(Google::Auth::RABProvider::HARD_EXPIRY_SECONDS - (Google::Auth::RABProvider::TTL_GRACE_PERIOD_SECONDS / 2.0))
      
      val = provider.allowed_locations
      assert_equal "0xCACHED_1", val

      provider.instance_variable_get(:@event).wait(1)

      assert_equal 2, calls
      assert_equal "0xCACHED_2", provider.instance_variable_get(:@cached_value)
    end
  end

  def test_retryable_error_loop
    with_mock_clock do
      calls = 0
      finish_fetch = Concurrent::Event.new
      fetch_block = proc do
        calls += 1
        raise SocketError, "Connection reset" if calls < 3
        finish_fetch.wait(5)
        "0xCACHED_AFTER_RETRY"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      assert_nil provider.allowed_locations # Wait fails (100ms over), returns nil

      finish_fetch.set
      provider.instance_variable_get(:@event).wait(1)

      # It should have successfully cached after retries
      assert_equal "0xCACHED_AFTER_RETRY", provider.allowed_locations
      assert_equal 3, calls
    end
  end

  def test_non_retryable_error_cooldown
    with_mock_clock do
      calls = 0
      fetch_block = proc do
        calls += 1
        raise StandardError, "HTTP 403 Forbidden" if calls < 2
        "0xCACHED"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      assert_nil provider.allowed_locations
      assert_equal 1, calls

      cooldown_expire = provider.instance_variable_get(:@cooldown_expire_time)
      refute_nil cooldown_expire
      assert_equal @mock_time + Google::Auth::RABProvider::INITIAL_LOOKUP_COOLDOWN_SECONDS, cooldown_expire

      assert_nil provider.allowed_locations
      assert_equal 1, calls

      # Advance past the initial 15-minute cooldown
      advance_time(Google::Auth::RABProvider::INITIAL_LOOKUP_COOLDOWN_SECONDS + 60)

      assert_equal "0xCACHED", provider.allowed_locations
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
        "0xCACHED"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      # Output initially nil because fetch is blocked on finish_fetch
      assert_nil provider.allowed_locations

      # Eventually finishes
      finish_fetch.set
      provider.instance_variable_get(:@event).wait(1)
      assert_equal "0xCACHED", provider.instance_variable_get(:@cached_value)
      assert_equal 1, calls
    end
  end

  def test_invalidate_cache!
    with_mock_clock do
      calls = 0
      fetch_block = proc do
        calls += 1
        "0xCACHED_#{calls}"
      end
      provider = Google::Auth::RABProvider.new(fetch_block, logger: @logger)

      assert_equal "0xCACHED_1", provider.allowed_locations
      
      provider.invalidate_cache!
      
      provider.instance_variable_get(:@event).wait(1)
      
      assert_equal "0xCACHED_2", provider.allowed_locations
      assert_equal 2, calls
    end
  end
end
