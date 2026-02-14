/**
 * Component Interaction Rate Limiter
 * 
 * Implements CWE-770 mitigation for Discord component interactions by enforcing
 * configurable rate limits on button clicks and select menu interactions.
 * 
 * Uses a sliding window log algorithm to provide fair rate limiting that prevents
 * both sustained abuse and burst attacks.
 */

import { logError, logVerbose, logWarn } from "../../logger.js";

/**
 * Component types that can be rate limited.
 */
export type RateLimitedComponentType = 'button' | 'selectMenu';

/**
 * Rate limiting configuration for component interactions.
 */
export type ComponentRateLimitConfig = {
  /** Enable or disable rate limiting. Default: true */
  enabled?: boolean;
  /** Maximum interactions allowed in time window. Default: 5 */
  maxInteractions?: number;
  /** Time window in milliseconds. Default: 10000 (10s) */
  windowMs?: number;
  /** Cleanup interval for stale records. Default: 60000 (1min) */
  cleanupIntervalMs?: number;
  /** Per-component-type limits */
  componentTypeLimits?: {
    button?: {
      maxInteractions?: number;
      windowMs?: number;
    };
    selectMenu?: {
      maxInteractions?: number;
      windowMs?: number;
    };
  };
  /** Track per component ID vs per component type. Default: false */
  perComponentId?: boolean;
  /** Message shown when rate limited. Default: generic message */
  rateLimitMessage?: string;
  /** Log rate limit violations. Default: true */
  logViolations?: boolean;
};

/**
 * Information about a rate limit check result.
 */
export interface RateLimitResult {
  /** Whether the interaction is allowed */
  allowed: boolean;
  /** Number of interactions remaining in current window */
  remaining: number;
  /** Milliseconds until the rate limit resets */
  resetAfterMs: number;
  /** Total limit for the current context */
  limit: number;
}

/**
 * Key components for rate limit tracking.
 */
export interface RateLimitKey {
  userId: string;
  channelId: string;
  componentType: RateLimitedComponentType;
  componentId?: string;
}

/**
 * Internal structure for tracking interaction timestamps.
 */
interface InteractionRecord {
  timestamps: number[];
  lastAccess: number;
}

/**
 * Rate limiter for Discord component interactions.
 * 
 * Implements a sliding window log algorithm to prevent resource exhaustion
 * from rapid component interactions (CWE-770 mitigation).
 * 
 * @example
 * ```typescript
 * const limiter = new ComponentInteractionRateLimiter({
 *   maxInteractions: 5,
 *   windowMs: 10000,
 * });
 * 
 * const result = limiter.checkAndRecord({
 *   userId: interaction.user.id,
 *   channelId: interaction.rawData.channel_id,
 *   componentType: 'button',
 * });
 * 
 * if (!result.allowed) {
 *   // Send rate limit error to user
 * }
 * ```
 */
export class ComponentInteractionRateLimiter {
  private readonly records: Map<string, InteractionRecord> = new Map();
  private readonly config: Required<ComponentRateLimitConfig>;
  private cleanupTimer: NodeJS.Timeout | null = null;

  constructor(config: ComponentRateLimitConfig = {}) {
    // Apply defaults for any missing configuration
    this.config = {
      enabled: config.enabled ?? true,
      maxInteractions: config.maxInteractions ?? 5,
      windowMs: config.windowMs ?? 10_000,
      cleanupIntervalMs: config.cleanupIntervalMs ?? 60_000,
      componentTypeLimits: config.componentTypeLimits ?? {},
      perComponentId: config.perComponentId ?? false,
      rateLimitMessage: config.rateLimitMessage ?? 
        "You're interacting too quickly. Please wait a moment.",
      logViolations: config.logViolations ?? true,
    };

    // Start cleanup interval if rate limiting is enabled
    if (this.config.enabled) {
      this.startCleanupInterval();
    }
  }

  /**
   * Generates a unique key for rate limit tracking.
   * 
   * Key format: userId:channelId:componentType[:componentId]
   * 
   * @param key - The components of the rate limit key
   * @returns A string key for the rate limit map
   */
  private generateKey(key: RateLimitKey): string {
    const parts = [key.userId, key.channelId, key.componentType];
    
    if (this.config.perComponentId && key.componentId) {
      parts.push(key.componentId);
    }
    
    return parts.join(':');
  }

  /**
   * Gets the effective limits for a specific component type.
   * Component-specific limits override global defaults.
   * 
   * @param componentType - The type of component being rate limited
   * @returns The effective maxInteractions and windowMs for this component type
   */
  private getEffectiveLimits(componentType: RateLimitedComponentType): {
    maxInteractions: number;
    windowMs: number;
  } {
    const typeConfig = this.config.componentTypeLimits?.[componentType];
    
    return {
      maxInteractions: typeConfig?.maxInteractions ?? this.config.maxInteractions,
      windowMs: typeConfig?.windowMs ?? this.config.windowMs,
    };
  }

  /**
   * Checks if an interaction is allowed and records it if so.
   * 
   * Uses a sliding window log algorithm:
   * 1. Remove all timestamps outside the current window
   * 2. Count remaining timestamps
   * 3. If under limit, add current timestamp and allow
   * 4. If at/over limit, deny without recording
   * 
   * @param key - The rate limit key identifying the interaction context
   * @returns Result indicating if allowed and rate limit status
   */
  checkAndRecord(key: RateLimitKey): RateLimitResult {
    // If rate limiting is disabled, always allow
    if (!this.config.enabled) {
      return {
        allowed: true,
        remaining: Number.MAX_SAFE_INTEGER,
        resetAfterMs: 0,
        limit: Number.MAX_SAFE_INTEGER,
      };
    }

    const now = Date.now();
    const recordKey = this.generateKey(key);
    const { maxInteractions, windowMs } = this.getEffectiveLimits(key.componentType);
    const windowStart = now - windowMs;

    // Get or create the interaction record
    let record = this.records.get(recordKey);
    
    if (!record) {
      record = { timestamps: [], lastAccess: now };
      this.records.set(recordKey, record);
    }

    // Sliding window: remove timestamps outside the current window
    record.timestamps = record.timestamps.filter(ts => ts > windowStart);
    record.lastAccess = now;

    // Calculate remaining interactions
    const currentCount = record.timestamps.length;
    const remaining = Math.max(0, maxInteractions - currentCount);

    // Calculate reset time (when the oldest timestamp expires)
    const oldestTimestamp = record.timestamps[0];
    const resetAfterMs = oldestTimestamp 
      ? Math.max(0, (oldestTimestamp + windowMs) - now)
      : 0;

    // Check if we're at the limit
    if (currentCount >= maxInteractions) {
      return {
        allowed: false,
        remaining: 0,
        resetAfterMs,
        limit: maxInteractions,
      };
    }

    // Record this interaction
    record.timestamps.push(now);

    return {
      allowed: true,
      remaining: remaining - 1, // Subtract 1 because we just used one
      resetAfterMs: windowMs, // Full window until this interaction expires
      limit: maxInteractions,
    };
  }

  /**
   * Checks rate limit status without recording an interaction.
   * Useful for pre-flight checks or displaying status.
   * 
   * @param key - The rate limit key identifying the interaction context
   * @returns Current rate limit status
   */
  check(key: RateLimitKey): RateLimitResult {
    if (!this.config.enabled) {
      return {
        allowed: true,
        remaining: Number.MAX_SAFE_INTEGER,
        resetAfterMs: 0,
        limit: Number.MAX_SAFE_INTEGER,
      };
    }

    const now = Date.now();
    const recordKey = this.generateKey(key);
    const { maxInteractions, windowMs } = this.getEffectiveLimits(key.componentType);
    const windowStart = now - windowMs;

    const record = this.records.get(recordKey);
    
    if (!record) {
      return {
        allowed: true,
        remaining: maxInteractions,
        resetAfterMs: 0,
        limit: maxInteractions,
      };
    }

    // Count only timestamps within the window
    const validTimestamps = record.timestamps.filter(ts => ts > windowStart);
    const currentCount = validTimestamps.length;
    const remaining = Math.max(0, maxInteractions - currentCount);
    
    const oldestTimestamp = validTimestamps[0];
    const resetAfterMs = oldestTimestamp 
      ? Math.max(0, (oldestTimestamp + windowMs) - now)
      : 0;

    return {
      allowed: currentCount < maxInteractions,
      remaining,
      resetAfterMs,
      limit: maxInteractions,
    };
  }

  /**
   * Manually resets rate limit for a specific key.
   * Useful for administrative purposes or testing.
   * 
   * @param key - The rate limit key to reset
   */
  reset(key: RateLimitKey): void {
    const recordKey = this.generateKey(key);
    this.records.delete(recordKey);
  }

  /**
   * Resets all rate limit records.
   * Use with caution - mainly for testing or administrative purposes.
   */
  resetAll(): void {
    this.records.clear();
  }

  /**
   * Gets the current configuration.
   * Returns a copy to prevent external modification.
   */
  getConfig(): Readonly<Required<ComponentRateLimitConfig>> {
    return { ...this.config };
  }

  /**
   * Gets the rate limit message configured for user feedback.
   */
  getRateLimitMessage(): string {
    return this.config.rateLimitMessage;
  }

  /**
   * Checks if violation logging is enabled.
   */
  shouldLogViolations(): boolean {
    return this.config.logViolations;
  }

  /**
   * Gets current statistics about rate limit tracking.
   * Useful for monitoring and debugging.
   */
  getStats(): {
    trackedKeys: number;
    totalRecordedInteractions: number;
    oldestRecord: number | null;
  } {
    let totalInteractions = 0;
    let oldestRecord: number | null = null;

    for (const record of this.records.values()) {
      totalInteractions += record.timestamps.length;
      
      if (record.timestamps.length > 0) {
        const oldest = Math.min(...record.timestamps);
        if (oldestRecord === null || oldest < oldestRecord) {
          oldestRecord = oldest;
        }
      }
    }

    return {
      trackedKeys: this.records.size,
      totalRecordedInteractions: totalInteractions,
      oldestRecord,
    };
  }

  /**
   * Starts the cleanup interval to remove stale records.
   * Prevents memory leaks from inactive users.
   */
  private startCleanupInterval(): void {
    if (this.cleanupTimer) {
      return; // Already running
    }

    this.cleanupTimer = setInterval(() => {
      this.cleanup();
    }, this.config.cleanupIntervalMs);

    // Ensure the timer doesn't prevent process exit
    if (this.cleanupTimer.unref) {
      this.cleanupTimer.unref();
    }
  }

  /**
   * Removes stale rate limit records.
   * A record is stale if all its timestamps are outside the window
   * and it hasn't been accessed recently.
   */
  private cleanup(): void {
    const now = Date.now();
    const staleThreshold = now - (this.config.windowMs * 2);

    for (const [key, record] of this.records.entries()) {
      // Remove if last access was before the stale threshold
      // and all timestamps have expired
      if (record.lastAccess < staleThreshold) {
        const validTimestamps = record.timestamps.filter(
          ts => ts > (now - this.config.windowMs)
        );
        
        if (validTimestamps.length === 0) {
          this.records.delete(key);
        }
      }
    }
  }

  /**
   * Stops the cleanup interval and releases resources.
   * Should be called when the rate limiter is no longer needed.
   */
  dispose(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    this.records.clear();
  }
}

/**
 * Factory function to create a rate limiter with default configuration.
 * Useful for testing or when full configuration isn't needed.
 */
export function createDefaultRateLimiter(): ComponentInteractionRateLimiter {
  return new ComponentInteractionRateLimiter({});
}