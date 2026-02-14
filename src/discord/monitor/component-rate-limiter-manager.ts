/**
 * Component Rate Limiter Manager
 * 
 * Manages rate limiter instances for different contexts (e.g., per-guild or global).
 * Follows singleton pattern for consistent rate limiting across the application.
 */

import { ComponentInteractionRateLimiter, type RateLimitKey, type RateLimitResult, type ComponentRateLimitConfig } from './component-rate-limiter.js';
import { logDebug, logError } from "../../logger.js";

/**
 * Manages rate limiter instances for different contexts.
 * 
 * This manager allows for:
 * - Global rate limiting (single instance)
 * - Per-guild rate limiting (separate instances per guild)
 * - Custom rate limiting contexts
 */
export class ComponentRateLimiterManager {
  private static instance: ComponentRateLimiterManager | null = null;
  
  private readonly globalLimiter: ComponentInteractionRateLimiter;
  private readonly guildLimiters: Map<string, ComponentInteractionRateLimiter> = new Map();
  private readonly defaultConfig: ComponentRateLimitConfig;

  private constructor(config: ComponentRateLimitConfig) {
    this.defaultConfig = config;
    this.globalLimiter = new ComponentInteractionRateLimiter(config);
    
    logDebug("ComponentRateLimiterManager initialized", {
      enabled: config.enabled ?? true,
      maxInteractions: config.maxInteractions ?? 5,
      windowMs: config.windowMs ?? 10000,
    });
  }

  /**
   * Initializes the singleton instance with configuration.
   * Must be called before getInstance().
   * 
   * @param config - Rate limiting configuration
   * @returns The manager instance
   */
  static initialize(config: ComponentRateLimitConfig): ComponentRateLimiterManager {
    if (ComponentRateLimiterManager.instance) {
      // If already initialized, dispose and recreate
      ComponentRateLimiterManager.instance.dispose();
    }
    
    ComponentRateLimiterManager.instance = new ComponentRateLimiterManager(config);
    return ComponentRateLimiterManager.instance;
  }

  /**
   * Gets the singleton instance.
   * Throws if not initialized.
   */
  static getInstance(): ComponentRateLimiterManager {
    if (!ComponentRateLimiterManager.instance) {
      throw new Error(
        'ComponentRateLimiterManager not initialized. Call initialize() first.'
      );
    }
    return ComponentRateLimiterManager.instance;
  }

  /**
   * Gets the singleton instance if it exists, otherwise returns null.
   * Useful for optional rate limiting checks.
   */
  static getInstanceOrNull(): ComponentRateLimiterManager | null {
    return ComponentRateLimiterManager.instance;
  }

  /**
   * Checks if the manager has been initialized.
   */
  static isInitialized(): boolean {
    return ComponentRateLimiterManager.instance !== null;
  }

  /**
   * Checks and records an interaction using the appropriate limiter.
   * Uses guild-specific limiter if guildId is provided, otherwise global.
   * 
   * @param key - Rate limit key
   * @param guildId - Optional guild ID for guild-specific limiting
   * @returns Rate limit result
   */
  checkAndRecord(key: RateLimitKey, guildId?: string): RateLimitResult {
    const limiter = guildId 
      ? this.getOrCreateGuildLimiter(guildId)
      : this.globalLimiter;
    
    return limiter.checkAndRecord(key);
  }

  /**
   * Checks rate limit status without recording.
   * 
   * @param key - Rate limit key
   * @param guildId - Optional guild ID for guild-specific limiting
   * @returns Rate limit result
   */
  check(key: RateLimitKey, guildId?: string): RateLimitResult {
    const limiter = guildId 
      ? this.getOrCreateGuildLimiter(guildId)
      : this.globalLimiter;
    
    return limiter.check(key);
  }

  /**
   * Gets the rate limit message for user feedback.
   */
  getRateLimitMessage(): string {
    return this.globalLimiter.getRateLimitMessage();
  }

  /**
   * Checks if violation logging is enabled.
   */
  shouldLogViolations(): boolean {
    return this.globalLimiter.shouldLogViolations();
  }

  /**
   * Gets or creates a rate limiter for a specific guild.
   * Allows per-guild rate limit tracking.
   */
  private getOrCreateGuildLimiter(guildId: string): ComponentInteractionRateLimiter {
    let limiter = this.guildLimiters.get(guildId);
    
    if (!limiter) {
      limiter = new ComponentInteractionRateLimiter(this.defaultConfig);
      this.guildLimiters.set(guildId, limiter);
      
      logDebug("Created guild-specific rate limiter", { guildId });
    }
    
    return limiter;
  }

  /**
   * Resets rate limits for a specific user across all contexts.
   * Useful for administrative purposes.
   */
  resetUser(userId: string, channelId: string): void {
    // Reset in global limiter
    this.globalLimiter.reset({ userId, channelId, componentType: 'button' });
    this.globalLimiter.reset({ userId, channelId, componentType: 'selectMenu' });
    
    // Reset in all guild limiters
    for (const limiter of this.guildLimiters.values()) {
      limiter.reset({ userId, channelId, componentType: 'button' });
      limiter.reset({ userId, channelId, componentType: 'selectMenu' });
    }
    
    logDebug("Reset rate limits for user", { userId, channelId });
  }

  /**
   * Gets aggregate statistics across all limiters.
   */
  getStats(): {
    global: ReturnType<ComponentInteractionRateLimiter['getStats']>;
    guilds: Map<string, ReturnType<ComponentInteractionRateLimiter['getStats']>>;
  } {
    const guildStats = new Map<string, ReturnType<ComponentInteractionRateLimiter['getStats']>>();
    
    for (const [guildId, limiter] of this.guildLimiters.entries()) {
      guildStats.set(guildId, limiter.getStats());
    }

    return {
      global: this.globalLimiter.getStats(),
      guilds: guildStats,
    };
  }

  /**
   * Disposes all rate limiters and cleans up resources.
   */
  dispose(): void {
    try {
      this.globalLimiter.dispose();
      
      for (const limiter of this.guildLimiters.values()) {
        limiter.dispose();
      }
      
      this.guildLimiters.clear();
      ComponentRateLimiterManager.instance = null;
      
      logDebug("ComponentRateLimiterManager disposed");
    } catch (error) {
      logError("Error disposing ComponentRateLimiterManager", {
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }
}