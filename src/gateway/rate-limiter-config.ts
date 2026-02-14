import type { OpenClawConfig } from "../config/config.js";
import { GatewayRateLimiter, type RateLimitEndpointConfig } from "./rate-limiter.js";

export function createGatewayRateLimiterFromConfig(config: OpenClawConfig): GatewayRateLimiter | undefined {
  const rateLimitConfig = config.gateway?.http?.rateLimit;
  
  // Rate limiting is enabled by default for security
  const isEnabled = rateLimitConfig?.enabled !== false;
  
  if (!isEnabled) {
    return undefined;
  }

  const endpointsConfig: RateLimitEndpointConfig = {
    auth: rateLimitConfig?.endpoints?.auth && {
      maxRequests: rateLimitConfig.endpoints.auth.maxRequests,
      windowMs: rateLimitConfig.endpoints.auth.windowMs,
      backoffMultiplier: rateLimitConfig.endpoints.auth.backoffMultiplier,
      maxBackoffMs: rateLimitConfig.endpoints.auth.maxBackoffMs,
    },
    chatCompletions: rateLimitConfig?.endpoints?.chatCompletions && {
      maxRequests: rateLimitConfig.endpoints.chatCompletions.maxRequests,
      windowMs: rateLimitConfig.endpoints.chatCompletions.windowMs,
    },
    toolsInvoke: rateLimitConfig?.endpoints?.toolsInvoke && {
      maxRequests: rateLimitConfig.endpoints.toolsInvoke.maxRequests,
      windowMs: rateLimitConfig.endpoints.toolsInvoke.windowMs,
    },
    responses: rateLimitConfig?.endpoints?.responses && {
      maxRequests: rateLimitConfig.endpoints.responses.maxRequests,
      windowMs: rateLimitConfig.endpoints.responses.windowMs,
    },
    hooks: rateLimitConfig?.endpoints?.hooks && {
      maxRequests: rateLimitConfig.endpoints.hooks.maxRequests,
      windowMs: rateLimitConfig.endpoints.hooks.windowMs,
    },
    default: rateLimitConfig?.endpoints?.default && {
      maxRequests: rateLimitConfig.endpoints.default.maxRequests,
      windowMs: rateLimitConfig.endpoints.default.windowMs,
    },
  };

  return new GatewayRateLimiter(endpointsConfig);
}