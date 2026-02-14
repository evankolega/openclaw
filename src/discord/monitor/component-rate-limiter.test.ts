/**
 * Tests for Component Interaction Rate Limiter
 * 
 * Tests the CWE-770 mitigation implementation for Discord component interactions.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { 
  ComponentInteractionRateLimiter,
  type RateLimitKey,
  type ComponentRateLimitConfig,
} from "./component-rate-limiter.js";

describe("ComponentInteractionRateLimiter", () => {
  let limiter: ComponentInteractionRateLimiter;

  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    limiter?.dispose();
    vi.useRealTimers();
  });

  describe("basic rate limiting", () => {
    it("should allow interactions under the limit", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 5,
        windowMs: 10_000,
      });

      const key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      // First 5 interactions should be allowed
      for (let i = 0; i < 5; i++) {
        const result = limiter.checkAndRecord(key);
        expect(result.allowed).toBe(true);
        expect(result.remaining).toBe(4 - i);
      }
    });

    it("should deny interactions over the limit", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 3,
        windowMs: 10_000,
      });

      const key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      // Use up the limit
      for (let i = 0; i < 3; i++) {
        const result = limiter.checkAndRecord(key);
        expect(result.allowed).toBe(true);
      }

      // 4th interaction should be denied
      const result = limiter.checkAndRecord(key);
      expect(result.allowed).toBe(false);
      expect(result.remaining).toBe(0);
    });

    it("should allow interactions after window expires", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 2,
        windowMs: 5_000,
      });

      const key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      // Use up the limit
      limiter.checkAndRecord(key);
      limiter.checkAndRecord(key);

      // Should be denied
      expect(limiter.checkAndRecord(key).allowed).toBe(false);

      // Advance time past the window
      vi.advanceTimersByTime(5_001);

      // Should be allowed again
      const result = limiter.checkAndRecord(key);
      expect(result.allowed).toBe(true);
      expect(result.remaining).toBe(1);
    });
  });

  describe("sliding window behavior", () => {
    it("should use sliding window, not fixed window", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 2,
        windowMs: 10_000,
      });

      const key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      // Interaction at t=0
      limiter.checkAndRecord(key);

      // Advance to t=5000
      vi.advanceTimersByTime(5_000);

      // Interaction at t=5000
      limiter.checkAndRecord(key);

      // At t=5000, both interactions are within the window, limit reached
      expect(limiter.checkAndRecord(key).allowed).toBe(false);

      // Advance to t=10001 (first interaction expires)
      vi.advanceTimersByTime(5_001);

      // Now only the t=5000 interaction is in the window
      const result = limiter.checkAndRecord(key);
      expect(result.allowed).toBe(true);
    });
  });

  describe("separate tracking", () => {
    it("should track users separately", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 2,
        windowMs: 10_000,
      });

      const user1Key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      const user2Key: RateLimitKey = {
        userId: "user2",
        channelId: "channel1",
        componentType: "button",
      };

      // User 1 uses their limit
      limiter.checkAndRecord(user1Key);
      limiter.checkAndRecord(user1Key);
      expect(limiter.checkAndRecord(user1Key).allowed).toBe(false);

      // User 2 should still have their full limit
      expect(limiter.checkAndRecord(user2Key).allowed).toBe(true);
      expect(limiter.checkAndRecord(user2Key).allowed).toBe(true);
      expect(limiter.checkAndRecord(user2Key).allowed).toBe(false);
    });

    it("should track channels separately", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 2,
        windowMs: 10_000,
      });

      const channel1Key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      const channel2Key: RateLimitKey = {
        userId: "user1",
        channelId: "channel2",
        componentType: "button",
      };

      // User uses limit in channel 1
      limiter.checkAndRecord(channel1Key);
      limiter.checkAndRecord(channel1Key);
      expect(limiter.checkAndRecord(channel1Key).allowed).toBe(false);

      // Same user should have limit in channel 2
      expect(limiter.checkAndRecord(channel2Key).allowed).toBe(true);
    });

    it("should track component types separately", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 2,
        windowMs: 10_000,
      });

      const buttonKey: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      const selectKey: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "selectMenu",
      };

      // Use up button limit
      limiter.checkAndRecord(buttonKey);
      limiter.checkAndRecord(buttonKey);
      expect(limiter.checkAndRecord(buttonKey).allowed).toBe(false);

      // Select menu should have separate limit
      expect(limiter.checkAndRecord(selectKey).allowed).toBe(true);
    });
  });

  describe("component type specific limits", () => {
    it("should apply different limits per component type", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 5,
        windowMs: 10_000,
        componentTypeLimits: {
          button: { maxInteractions: 3 },
          selectMenu: { maxInteractions: 2 },
        },
      });

      const buttonKey: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      const selectKey: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "selectMenu",
      };

      // Button should allow 3
      expect(limiter.checkAndRecord(buttonKey).allowed).toBe(true);
      expect(limiter.checkAndRecord(buttonKey).allowed).toBe(true);
      expect(limiter.checkAndRecord(buttonKey).allowed).toBe(true);
      expect(limiter.checkAndRecord(buttonKey).allowed).toBe(false);

      // Select menu should only allow 2
      expect(limiter.checkAndRecord(selectKey).allowed).toBe(true);
      expect(limiter.checkAndRecord(selectKey).allowed).toBe(true);
      expect(limiter.checkAndRecord(selectKey).allowed).toBe(false);
    });
  });

  describe("disabled rate limiting", () => {
    it("should allow all interactions when disabled", () => {
      limiter = new ComponentInteractionRateLimiter({
        enabled: false,
        maxInteractions: 1,
      });

      const key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      // Should allow unlimited interactions when disabled
      for (let i = 0; i < 100; i++) {
        expect(limiter.checkAndRecord(key).allowed).toBe(true);
      }
    });
  });

  describe("per-component ID tracking", () => {
    it("should track separately by component ID when enabled", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 2,
        windowMs: 10_000,
        perComponentId: true,
      });

      const button1Key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
        componentId: "button_1",
      };

      const button2Key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
        componentId: "button_2",
      };

      // Use up limit on button 1
      limiter.checkAndRecord(button1Key);
      limiter.checkAndRecord(button1Key);
      expect(limiter.checkAndRecord(button1Key).allowed).toBe(false);

      // Button 2 should have its own limit
      expect(limiter.checkAndRecord(button2Key).allowed).toBe(true);
    });

    it("should combine component IDs when perComponentId is false", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 2,
        windowMs: 10_000,
        perComponentId: false,
      });

      const button1Key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
        componentId: "button_1",
      };

      const button2Key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
        componentId: "button_2",
      };

      // Interactions on different buttons share the limit
      limiter.checkAndRecord(button1Key);
      limiter.checkAndRecord(button2Key);
      
      // Both should be denied now
      expect(limiter.checkAndRecord(button1Key).allowed).toBe(false);
      expect(limiter.checkAndRecord(button2Key).allowed).toBe(false);
    });
  });

  describe("check without record", () => {
    it("should check status without affecting limits", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 2,
        windowMs: 10_000,
      });

      const key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      // Check without recording - should show full availability
      let status = limiter.check(key);
      expect(status.allowed).toBe(true);
      expect(status.remaining).toBe(2);

      // Record one interaction
      limiter.checkAndRecord(key);

      // Check should show reduced availability
      status = limiter.check(key);
      expect(status.allowed).toBe(true);
      expect(status.remaining).toBe(1);

      // Multiple checks shouldn't change anything
      limiter.check(key);
      limiter.check(key);
      limiter.check(key);

      status = limiter.check(key);
      expect(status.remaining).toBe(1);
    });
  });

  describe("reset functionality", () => {
    it("should reset specific key", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 2,
        windowMs: 10_000,
      });

      const key: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      // Use up limit
      limiter.checkAndRecord(key);
      limiter.checkAndRecord(key);
      expect(limiter.checkAndRecord(key).allowed).toBe(false);

      // Reset
      limiter.reset(key);

      // Should have full limit again
      expect(limiter.checkAndRecord(key).allowed).toBe(true);
      expect(limiter.check(key).remaining).toBe(1);
    });

    it("should reset all keys", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 1,
        windowMs: 10_000,
      });

      const key1: RateLimitKey = {
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      };

      const key2: RateLimitKey = {
        userId: "user2",
        channelId: "channel2",
        componentType: "selectMenu",
      };

      // Use up both limits
      limiter.checkAndRecord(key1);
      limiter.checkAndRecord(key2);
      expect(limiter.checkAndRecord(key1).allowed).toBe(false);
      expect(limiter.checkAndRecord(key2).allowed).toBe(false);

      // Reset all
      limiter.resetAll();

      // Both should be allowed
      expect(limiter.checkAndRecord(key1).allowed).toBe(true);
      expect(limiter.checkAndRecord(key2).allowed).toBe(true);
    });
  });

  describe("statistics", () => {
    it("should provide accurate statistics", () => {
      limiter = new ComponentInteractionRateLimiter({
        maxInteractions: 10,
        windowMs: 10_000,
      });

      // Initial stats
      let stats = limiter.getStats();
      expect(stats.trackedKeys).toBe(0);
      expect(stats.totalRecordedInteractions).toBe(0);

      // Add some interactions
      limiter.checkAndRecord({
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      });

      limiter.checkAndRecord({
        userId: "user1",
        channelId: "channel1",
        componentType: "button",
      });

      limiter.checkAndRecord({
        userId: "user2",
        channelId: "channel1",
        componentType: "button",
      });

      stats = limiter.getStats();
      expect(stats.trackedKeys).toBe(2);
      expect(stats.totalRecordedInteractions).toBe(3);
    });
  });

  describe("configuration", () => {
    it("should use default values", () => {
      limiter = new ComponentInteractionRateLimiter();

      const config = limiter.getConfig();
      expect(config.enabled).toBe(true);
      expect(config.maxInteractions).toBe(5);
      expect(config.windowMs).toBe(10_000);
      expect(config.cleanupIntervalMs).toBe(60_000);
      expect(config.perComponentId).toBe(false);
      expect(config.logViolations).toBe(true);
      expect(config.rateLimitMessage).toBe("You're interacting too quickly. Please wait a moment.");
    });

    it("should allow custom configuration", () => {
      const config: ComponentRateLimitConfig = {
        enabled: false,
        maxInteractions: 3,
        windowMs: 5_000,
        rateLimitMessage: "Custom message",
        logViolations: false,
      };

      limiter = new ComponentInteractionRateLimiter(config);

      const appliedConfig = limiter.getConfig();
      expect(appliedConfig.enabled).toBe(false);
      expect(appliedConfig.maxInteractions).toBe(3);
      expect(appliedConfig.windowMs).toBe(5_000);
      expect(appliedConfig.rateLimitMessage).toBe("Custom message");
      expect(appliedConfig.logViolations).toBe(false);
    });
  });
});