import type { IncomingMessage } from "node:http";
import { resolveGatewayClientIp } from "./net.js";

export interface RateLimitConfig {
  /** Maximum requests per window */
  maxRequests: number;
  /** Window duration in milliseconds */
  windowMs: number;
  /** Exponential backoff multiplier for failed auth attempts */
  backoffMultiplier?: number;
  /** Maximum backoff duration in milliseconds */
  maxBackoffMs?: number;
}

export interface RateLimitEndpointConfig {
  /** Rate limits for authentication endpoints */
  auth?: RateLimitConfig;
  /** Rate limits for chat completions endpoint */
  chatCompletions?: RateLimitConfig;
  /** Rate limits for tools invoke endpoint */
  toolsInvoke?: RateLimitConfig;
  /** Rate limits for responses endpoint */
  responses?: RateLimitConfig;
  /** Rate limits for webhook endpoints */
  hooks?: RateLimitConfig;
  /** Default rate limits for other endpoints */
  default?: RateLimitConfig;
}

interface ClientRateState {
  /** Number of requests in current window */
  count: number;
  /** Window start timestamp */
  windowStart: number;
  /** Number of consecutive failed auth attempts */
  failedAuthAttempts: number;
  /** Timestamp when auth backoff expires */
  authBackoffUntil: number;
}

interface RateLimitResult {
  /** Whether the request is allowed */
  allowed: boolean;
  /** Reason for rejection if not allowed */
  reason?: "rate_limit" | "auth_backoff";
  /** Retry-after header value in seconds */
  retryAfter?: number;
}

export class GatewayRateLimiter {
  private readonly clients = new Map<string, ClientRateState>();
  private readonly config: Required<RateLimitEndpointConfig>;
  private cleanupInterval: NodeJS.Timeout;
  private readonly maxClients: number;

  constructor(config: RateLimitEndpointConfig, options?: { maxClients?: number }) {
    // Set default configurations with security best practices
    this.config = {
      auth: {
        maxRequests: 10,
        windowMs: 60000, // 1 minute
        backoffMultiplier: 2,
        maxBackoffMs: 300000, // 5 minutes
        ...config.auth,
      },
      chatCompletions: {
        maxRequests: 100,
        windowMs: 60000, // 1 minute
        ...config.chatCompletions,
      },
      toolsInvoke: {
        maxRequests: 60,
        windowMs: 60000, // 1 minute
        ...config.toolsInvoke,
      },
      responses: {
        maxRequests: 60,
        windowMs: 60000, // 1 minute
        ...config.responses,
      },
      hooks: {
        maxRequests: 30,
        windowMs: 60000, // 1 minute
        ...config.hooks,
      },
      default: {
        maxRequests: 100,
        windowMs: 60000, // 1 minute
        ...config.default,
      },
    };

    // Validate configuration
    this.validateConfig();
    
    // Set memory limits to prevent DoS
    this.maxClients = options?.maxClients ?? 100000;

    // Clean up expired client states every 1 minute (more frequent)
    this.cleanupInterval = setInterval(() => {
      this.cleanup();
    }, 60000);
  }

  /**
   * Check if a request should be rate limited
   */
  checkRateLimit(params: {
    req: IncomingMessage;
    trustedProxies?: string[];
    endpoint: keyof RateLimitEndpointConfig;
  }): RateLimitResult {
    const { req, trustedProxies, endpoint } = params;
    
    // Get client IP using existing utility
    const clientIp = resolveGatewayClientIp({
      remoteAddr: req.socket?.remoteAddress ?? "",
      forwardedFor: Array.isArray(req.headers["x-forwarded-for"]) 
        ? req.headers["x-forwarded-for"][0]
        : req.headers["x-forwarded-for"],
      realIp: Array.isArray(req.headers["x-real-ip"]) 
        ? req.headers["x-real-ip"][0] 
        : req.headers["x-real-ip"],
      trustedProxies,
    });

    if (!clientIp) {
      // Allow if we can't determine IP (fallback for unusual network configs)
      return { allowed: true };
    }

    const config = this.config[endpoint] || this.config.default;
    const now = Date.now();

    // Get or create client state with memory limit enforcement
    const clientState = this.getOrCreateClientState(clientIp, now);

    // Check auth backoff for authentication endpoints
    if (endpoint === "auth" && now < clientState.authBackoffUntil) {
      const retryAfter = Math.ceil((clientState.authBackoffUntil - now) / 1000);
      // Add jitter to prevent thundering herd
      const jitteredRetryAfter = retryAfter + Math.floor(Math.random() * 3);
      return {
        allowed: false,
        reason: "auth_backoff",
        retryAfter: jitteredRetryAfter,
      };
    }

    // Check if we need to reset the window
    if (now - clientState.windowStart >= config.windowMs) {
      clientState.count = 0;
      clientState.windowStart = now;
    }

    // Atomic increment-then-check to avoid race conditions
    const currentCount = ++clientState.count;

    // Check rate limit
    if (currentCount > config.maxRequests) {
      const retryAfterMs = config.windowMs - (now - clientState.windowStart);
      const retryAfterSec = Math.ceil(retryAfterMs / 1000);
      // Add jitter to prevent thundering herd
      const jitteredRetryAfter = retryAfterSec + Math.floor(Math.random() * 3);
      return {
        allowed: false,
        reason: "rate_limit",
        retryAfter: jitteredRetryAfter,
      };
    }

    return { allowed: true };
  }

  /**
   * Record a failed authentication attempt for exponential backoff
   */
  recordFailedAuth(params: {
    req: IncomingMessage;
    trustedProxies?: string[];
  }): void {
    const { req, trustedProxies } = params;
    
    const clientIp = resolveGatewayClientIp({
      remoteAddr: req.socket?.remoteAddress ?? "",
      forwardedFor: Array.isArray(req.headers["x-forwarded-for"]) 
        ? req.headers["x-forwarded-for"][0]
        : req.headers["x-forwarded-for"],
      realIp: Array.isArray(req.headers["x-real-ip"]) 
        ? req.headers["x-real-ip"][0] 
        : req.headers["x-real-ip"],
      trustedProxies,
    });

    if (!clientIp) return;

    const config = this.config.auth;
    const now = Date.now();

    let clientState = this.clients.get(clientIp);
    if (!clientState) {
      clientState = {
        count: 0,
        windowStart: now,
        failedAuthAttempts: 0,
        authBackoffUntil: 0,
      };
      this.clients.set(clientIp, clientState);
    }

    clientState.failedAuthAttempts++;

    // Calculate exponential backoff
    const backoffMultiplier = config.backoffMultiplier ?? 2;
    const maxBackoffMs = config.maxBackoffMs ?? 300000;
    const backoffMs = Math.min(
      1000 * Math.pow(backoffMultiplier, clientState.failedAuthAttempts - 1),
      maxBackoffMs
    );

    clientState.authBackoffUntil = now + backoffMs;
  }

  /**
   * Reset failed auth attempts for a client (on successful auth)
   */
  resetFailedAuth(params: {
    req: IncomingMessage;
    trustedProxies?: string[];
  }): void {
    const { req, trustedProxies } = params;
    
    const clientIp = resolveGatewayClientIp({
      remoteAddr: req.socket?.remoteAddress ?? "",
      forwardedFor: Array.isArray(req.headers["x-forwarded-for"]) 
        ? req.headers["x-forwarded-for"][0]
        : req.headers["x-forwarded-for"],
      realIp: Array.isArray(req.headers["x-real-ip"]) 
        ? req.headers["x-real-ip"][0] 
        : req.headers["x-real-ip"],
      trustedProxies,
    });

    if (!clientIp) return;

    const clientState = this.clients.get(clientIp);
    if (clientState) {
      clientState.failedAuthAttempts = 0;
      clientState.authBackoffUntil = 0;
    }
  }

  /**
   * Clean up expired client states
   */
  private cleanup(): void {
    const now = Date.now();
    const maxAge = Math.max(
      this.config.auth.windowMs,
      this.config.chatCompletions.windowMs,
      this.config.toolsInvoke.windowMs,
      this.config.responses.windowMs,
      this.config.hooks.windowMs,
      this.config.default.windowMs,
      this.config.auth.maxBackoffMs ?? 300000
    );

    for (const [clientIp, state] of this.clients.entries()) {
      // Remove states that are older than the maximum window or backoff time
      if (
        now - state.windowStart > maxAge &&
        now > state.authBackoffUntil
      ) {
        this.clients.delete(clientIp);
      }
    }
  }

  /**
   * Get current rate limit stats for a client (for debugging/monitoring)
   */
  getClientStats(params: {
    req: IncomingMessage;
    trustedProxies?: string[];
  }): ClientRateState | null {
    const { req, trustedProxies } = params;
    
    const clientIp = resolveGatewayClientIp({
      remoteAddr: req.socket?.remoteAddress ?? "",
      forwardedFor: Array.isArray(req.headers["x-forwarded-for"]) 
        ? req.headers["x-forwarded-for"][0]
        : req.headers["x-forwarded-for"],
      realIp: Array.isArray(req.headers["x-real-ip"]) 
        ? req.headers["x-real-ip"][0] 
        : req.headers["x-real-ip"],
      trustedProxies,
    });

    if (!clientIp) return null;
    return this.clients.get(clientIp) ?? null;
  }

  /**
   * Get or create client state with memory limit enforcement
   */
  private getOrCreateClientState(clientIp: string, now: number): ClientRateState {
    let state = this.clients.get(clientIp);
    
    if (!state) {
      // Enforce maximum entries to prevent memory exhaustion
      if (this.clients.size >= this.maxClients) {
        this.evictOldestEntries(Math.floor(this.maxClients * 0.1)); // Evict 10%
      }
      
      state = {
        count: 0,
        windowStart: now,
        failedAuthAttempts: 0,
        authBackoffUntil: 0,
      };
      this.clients.set(clientIp, state);
    }
    
    return state;
  }

  /**
   * Evict oldest entries (LRU eviction)
   */
  private evictOldestEntries(count: number): void {
    // Map maintains insertion order, so oldest entries are first
    const keysToDelete = Array.from(this.clients.keys()).slice(0, count);
    keysToDelete.forEach(key => this.clients.delete(key));
  }

  /**
   * Validate configuration to prevent misconfigurations
   */
  private validateConfig(): void {
    for (const [endpoint, config] of Object.entries(this.config)) {
      if (config.maxRequests < 1) {
        throw new Error(`${endpoint}.maxRequests must be at least 1, got: ${config.maxRequests}`);
      }
      if (config.windowMs < 1000) {
        throw new Error(`${endpoint}.windowMs must be at least 1000ms, got: ${config.windowMs}`);
      }
      if (config.backoffMultiplier !== undefined && config.backoffMultiplier < 1) {
        throw new Error(`${endpoint}.backoffMultiplier must be at least 1, got: ${config.backoffMultiplier}`);
      }
      if (config.maxBackoffMs !== undefined && config.maxBackoffMs < 1000) {
        throw new Error(`${endpoint}.maxBackoffMs must be at least 1000ms, got: ${config.maxBackoffMs}`);
      }
    }
  }

  /**
   * Destroy the rate limiter and clean up resources
   */
  destroy(): void {
    clearInterval(this.cleanupInterval);
    this.clients.clear();
  }
}