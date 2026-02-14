import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import type { IncomingMessage } from "node:http";
import { GatewayRateLimiter } from "./rate-limiter.js";

// Mock the resolveGatewayClientIp function
vi.mock("./net.js", () => ({
  resolveGatewayClientIp: vi.fn(({ remoteAddr }) => {
    // Return a simple IP for testing
    return remoteAddr || "192.168.1.100";
  }),
}));

function createMockRequest(clientIp = "192.168.1.100"): IncomingMessage {
  return {
    socket: {
      remoteAddress: clientIp,
    },
    headers: {},
    url: "/test",
  } as IncomingMessage;
}

describe("GatewayRateLimiter", () => {
  let rateLimiter: GatewayRateLimiter;

  beforeEach(() => {
    vi.useFakeTimers();
    rateLimiter = new GatewayRateLimiter({
      auth: {
        maxRequests: 5,
        windowMs: 60000,
        backoffMultiplier: 2,
        maxBackoffMs: 300000,
      },
      default: {
        maxRequests: 10,
        windowMs: 60000,
      },
    });
  });

  afterEach(() => {
    rateLimiter.destroy();
    vi.useRealTimers();
  });

  describe("basic rate limiting", () => {
    it("should allow requests within the limit", () => {
      const req = createMockRequest();
      
      for (let i = 0; i < 10; i++) {
        const result = rateLimiter.checkRateLimit({
          req,
          trustedProxies: [],
          endpoint: "default",
        });
        expect(result.allowed).toBe(true);
      }
    });

    it("should reject requests exceeding the limit", () => {
      const req = createMockRequest();
      
      // Use up the limit
      for (let i = 0; i < 10; i++) {
        rateLimiter.checkRateLimit({
          req,
          trustedProxies: [],
          endpoint: "default",
        });
      }
      
      // Next request should be rejected
      const result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "default",
      });
      
      expect(result.allowed).toBe(false);
      expect(result.reason).toBe("rate_limit");
      expect(result.retryAfter).toBeGreaterThan(0);
    });

    it("should reset rate limit after window expires", () => {
      const req = createMockRequest();
      
      // Use up the limit
      for (let i = 0; i < 10; i++) {
        rateLimiter.checkRateLimit({
          req,
          trustedProxies: [],
          endpoint: "default",
        });
      }
      
      // Should be rate limited
      let result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "default",
      });
      expect(result.allowed).toBe(false);
      
      // Advance time past window
      vi.advanceTimersByTime(61000);
      
      // Should be allowed again
      result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "default",
      });
      expect(result.allowed).toBe(true);
    });

    it("should track different IPs separately", () => {
      const req1 = createMockRequest("192.168.1.100");
      const req2 = createMockRequest("192.168.1.101");
      
      // Use up limit for first IP
      for (let i = 0; i < 10; i++) {
        rateLimiter.checkRateLimit({
          req: req1,
          trustedProxies: [],
          endpoint: "default",
        });
      }
      
      // First IP should be rate limited
      let result1 = rateLimiter.checkRateLimit({
        req: req1,
        trustedProxies: [],
        endpoint: "default",
      });
      expect(result1.allowed).toBe(false);
      
      // Second IP should still be allowed
      let result2 = rateLimiter.checkRateLimit({
        req: req2,
        trustedProxies: [],
        endpoint: "default",
      });
      expect(result2.allowed).toBe(true);
    });
  });

  describe("authentication backoff", () => {
    it("should apply exponential backoff for failed auth attempts", () => {
      const req = createMockRequest();
      
      // Record first failed auth
      rateLimiter.recordFailedAuth({ req, trustedProxies: [] });
      
      // Should be in backoff
      let result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "auth",
      });
      expect(result.allowed).toBe(false);
      expect(result.reason).toBe("auth_backoff");
      
      // Advance time to clear first backoff
      vi.advanceTimersByTime(1500);
      
      result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "auth",
      });
      expect(result.allowed).toBe(true);
      
      // Record second failed auth
      rateLimiter.recordFailedAuth({ req, trustedProxies: [] });
      
      // Should have longer backoff now (2^1 = 2 seconds)
      result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "auth",
      });
      expect(result.allowed).toBe(false);
      expect(result.reason).toBe("auth_backoff");
      
      // First backoff duration shouldn't be enough
      vi.advanceTimersByTime(1500);
      result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "auth",
      });
      expect(result.allowed).toBe(false);
      
      // But 2 seconds should be enough
      vi.advanceTimersByTime(1000);
      result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "auth",
      });
      expect(result.allowed).toBe(true);
    });

    it("should reset backoff on successful auth", () => {
      const req = createMockRequest();
      
      // Record failed auth attempts
      rateLimiter.recordFailedAuth({ req, trustedProxies: [] });
      rateLimiter.recordFailedAuth({ req, trustedProxies: [] });
      
      // Should be in backoff
      let result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "auth",
      });
      expect(result.allowed).toBe(false);
      
      // Reset on successful auth
      rateLimiter.resetFailedAuth({ req, trustedProxies: [] });
      
      // Should be allowed immediately
      result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "auth",
      });
      expect(result.allowed).toBe(true);
    });

    it("should cap backoff at maximum duration", () => {
      const req = createMockRequest();
      
      // Record many failed attempts to exceed max backoff
      for (let i = 0; i < 20; i++) {
        rateLimiter.recordFailedAuth({ req, trustedProxies: [] });
      }
      
      const result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "auth",
      });
      
      expect(result.allowed).toBe(false);
      expect(result.retryAfter).toBeLessThanOrEqual(300); // maxBackoffMs is 300000ms = 300 seconds
    });
  });

  describe("endpoint-specific limits", () => {
    it("should apply different limits for different endpoints", () => {
      const req = createMockRequest();
      
      // Auth endpoint should have lower limit (5)
      for (let i = 0; i < 5; i++) {
        const result = rateLimiter.checkRateLimit({
          req,
          trustedProxies: [],
          endpoint: "auth",
        });
        expect(result.allowed).toBe(true);
      }
      
      // 6th request should be rejected for auth
      let result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "auth",
      });
      expect(result.allowed).toBe(false);
      
      // But default endpoint should still allow more
      result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "default",
      });
      expect(result.allowed).toBe(true);
    });
  });

  describe("cleanup", () => {
    it("should clean up expired client states", () => {
      const req1 = createMockRequest("192.168.1.100");
      const req2 = createMockRequest("192.168.1.101");
      
      // Make requests to create client states
      rateLimiter.checkRateLimit({
        req: req1,
        trustedProxies: [],
        endpoint: "default",
      });
      
      rateLimiter.checkRateLimit({
        req: req2,
        trustedProxies: [],
        endpoint: "default",
      });
      
      // Both should have stats
      expect(rateLimiter.getClientStats({ req: req1, trustedProxies: [] })).toBeTruthy();
      expect(rateLimiter.getClientStats({ req: req2, trustedProxies: [] })).toBeTruthy();
      
      // Advance time way past cleanup threshold
      vi.advanceTimersByTime(400000);
      
      // Trigger cleanup by making a new request
      rateLimiter.checkRateLimit({
        req: createMockRequest("192.168.1.102"),
        trustedProxies: [],
        endpoint: "default",
      });
      
      // Old states should be cleaned up
      expect(rateLimiter.getClientStats({ req: req1, trustedProxies: [] })).toBeNull();
      expect(rateLimiter.getClientStats({ req: req2, trustedProxies: [] })).toBeNull();
    });
  });

  describe("client stats", () => {
    it("should return client stats", () => {
      const req = createMockRequest();
      
      // Initially no stats
      expect(rateLimiter.getClientStats({ req, trustedProxies: [] })).toBeNull();
      
      // Make a request
      rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "default",
      });
      
      // Should have stats now
      const stats = rateLimiter.getClientStats({ req, trustedProxies: [] });
      expect(stats).toBeTruthy();
      expect(stats!.count).toBe(1);
      expect(stats!.failedAuthAttempts).toBe(0);
    });
  });

  describe("edge cases", () => {
    it("should handle missing client IP gracefully", () => {
      const req = {
        socket: {},
        headers: {},
        url: "/test",
      } as IncomingMessage;
      
      // Should default to allowing when IP can't be determined
      const result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "default",
      });
      
      expect(result.allowed).toBe(true);
    });

    it("should handle destroy gracefully", () => {
      const req = createMockRequest();
      
      rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "default",
      });
      
      expect(() => rateLimiter.destroy()).not.toThrow();
      
      // Should still work after destroy (though cleanup won't run)
      const result = rateLimiter.checkRateLimit({
        req,
        trustedProxies: [],
        endpoint: "default",
      });
      expect(result.allowed).toBe(true);
    });
  });
});