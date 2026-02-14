/**
 * @fileoverview Payload Sanitization System for CWE-532 Mitigation
 * 
 * This module provides comprehensive sanitization for API payloads before logging.
 * It implements defense-in-depth with multiple layers of protection:
 * 
 * 1. Field-level filtering - Remove entire sensitive fields
 * 2. Secret detection - Regex-based detection of API keys, tokens, passwords
 * 3. PII redaction - SSN, phone numbers, emails, credit cards
 * 4. Content truncation - Limit payload size for debugging
 * 
 * SECURITY NOTE: This is a security-critical module. Changes should be reviewed
 * by security team and tested against the test cases in payload-sanitizer.test.ts
 * 
 * @see https://cwe.mitre.org/data/definitions/532.html
 */

import { createSubsystemLogger } from "../logging/subsystem.js";

const log = createSubsystemLogger("payload-sanitizer");

// =============================================================================
// TYPES AND INTERFACES
// =============================================================================

/**
 * Sanitization levels providing increasing levels of protection.
 * 
 * - NONE: No sanitization (DANGEROUS - only for isolated debugging)
 * - MINIMAL: Only obvious secrets like API keys
 * - STANDARD: Secrets + PII + sensitive fields (recommended)
 * - PARANOID: Maximum sanitization, truncates all content
 */
export enum SanitizationLevel {
  NONE = 'none',
  MINIMAL = 'minimal',
  STANDARD = 'standard',
  PARANOID = 'paranoid',
}

export interface SanitizationConfig {
  /** The sanitization level to apply */
  level: SanitizationLevel;
  
  /** Maximum length for string content (0 = unlimited) */
  maxContentLength: number;
  
  /** Maximum depth for nested object traversal */
  maxDepth: number;
  
  /** Additional custom patterns to detect */
  customPatterns: SecretPattern[];
  
  /** Additional field names to filter */
  customSensitiveFields: string[];
  
  /** Whether to log warnings about sanitization */
  logWarnings: boolean;
  
  /** Whether to include redaction type hints (e.g., [REDACTED:API_KEY]) */
  includeRedactionHints: boolean;
  
  /** Whether running in production (forces minimum STANDARD level) */
  isProduction: boolean;
}

export interface SecretPattern {
  /** Human-readable name for this pattern */
  name: string;
  
  /** Regex pattern to match */
  pattern: RegExp;
  
  /** Minimum sanitization level where this pattern applies */
  minLevel: SanitizationLevel;
}

export interface SanitizationResult {
  /** The sanitized data */
  sanitized: unknown;
  
  /** Count of redactions performed */
  redactionCount: number;
  
  /** Types of sensitive data detected */
  detectedTypes: string[];
  
  /** Whether content was truncated */
  wasTruncated: boolean;
  
  /** Warnings generated during sanitization */
  warnings: string[];
}

export interface SanitizationStats {
  totalRedactions: number;
  byType: Record<string, number>;
  fieldsRemoved: string[];
  truncatedFields: string[];
}

// =============================================================================
// PATTERN DEFINITIONS
// =============================================================================

/**
 * Comprehensive list of regex patterns for detecting secrets.
 * 
 * These patterns are ordered roughly by specificity - more specific patterns
 * (like Anthropic API keys) come before generic patterns.
 */
export const SECRET_PATTERNS: SecretPattern[] = [
  // === API Keys (Specific Providers) ===
  {
    name: 'ANTHROPIC_API_KEY',
    pattern: /sk-ant-[a-zA-Z0-9_-]{20,}/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'OPENAI_API_KEY',
    pattern: /sk-[a-zA-Z0-9]{20,}/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'OPENAI_PROJECT_KEY',
    pattern: /sk-proj-[a-zA-Z0-9_-]{20,}/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'AWS_ACCESS_KEY',
    pattern: /AKIA[0-9A-Z]{16}/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'GITHUB_TOKEN',
    pattern: /gh[pousr]_[A-Za-z0-9_]{36,}/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'GITHUB_FINE_GRAINED',
    pattern: /github_pat_[A-Za-z0-9_]{22,}/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'GOOGLE_API_KEY',
    pattern: /AIza[0-9A-Za-z_-]{35}/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },

  // === Generic Secret Patterns ===
  {
    name: 'BEARER_TOKEN',
    pattern: /Bearer\s+[a-zA-Z0-9_\-.~+/]+=*/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'BASIC_AUTH',
    pattern: /Basic\s+[a-zA-Z0-9+/]+=*/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'JWT_TOKEN',
    pattern: /eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'PRIVATE_KEY_HEADER',
    pattern: /-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+(RSA\s+)?PRIVATE\s+KEY-----/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'GENERIC_API_KEY',
    pattern: /(?:api[_-]?key|apikey|api[_-]?secret|secret[_-]?key)[\s]*[=:]\s*["']?([a-zA-Z0-9_\-]{16,})["']?/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },
  {
    name: 'PASSWORD_FIELD',
    pattern: /(?:password|passwd|pwd)[\s]*[=:]\s*["']?([^\s"']{4,})["']?/gi,
    minLevel: SanitizationLevel.MINIMAL,
  },

  // === PII Patterns (Standard level and above) ===
  {
    name: 'SSN',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    minLevel: SanitizationLevel.STANDARD,
  },
  {
    name: 'CREDIT_CARD',
    pattern: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b/g,
    minLevel: SanitizationLevel.STANDARD,
  },
  {
    name: 'PHONE_US',
    pattern: /\b(?:\+1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
    minLevel: SanitizationLevel.STANDARD,
  },
  {
    name: 'EMAIL',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
    minLevel: SanitizationLevel.STANDARD,
  },
  {
    name: 'IP_ADDRESS',
    pattern: /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g,
    minLevel: SanitizationLevel.PARANOID, // Often needed for debugging
  },
];

/**
 * Field names that should be entirely removed or redacted.
 * These are checked case-insensitively with various naming conventions.
 */
export const SENSITIVE_FIELD_NAMES: Set<string> = new Set([
  // Authentication
  'password',
  'passwd',
  'pwd',
  'secret',
  'apikey',
  'api_key',
  'apiKey',
  'api-key',
  'token',
  'accesstoken',
  'access_token',
  'accessToken',
  'access-token',
  'refreshtoken',
  'refresh_token',
  'refreshToken',
  'refresh-token',
  'bearer',
  'authorization',
  'auth',
  'credentials',
  'credential',
  'privatekey',
  'private_key',
  'privateKey',
  'private-key',
  'secretkey',
  'secret_key',
  'secretKey',
  'secret-key',
  
  // Session related
  'sessionkey',
  'session_key',
  'sessionKey',
  'session-key',
  'sessiontoken',
  'session_token',
  'sessionToken',
  'session-token',
  'cookie',
  'cookies',
  'set-cookie',
  
  // Personal Data
  'ssn',
  'socialsecuritynumber',
  'social_security_number',
  'taxid',
  'tax_id',
  'creditcard',
  'credit_card',
  'cardnumber',
  'card_number',
  'cvv',
  'cvc',
  'pin',
]);

/**
 * Fields that indicate the content might be a system prompt with embedded secrets.
 */
export const SYSTEM_PROMPT_FIELDS: Set<string> = new Set([
  'system',
  'systemprompt',
  'system_prompt',
  'systemPrompt',
  'instructions',
  'context',
]);

// =============================================================================
// CONFIGURATION
// =============================================================================

/**
 * Default sanitization configuration.
 * Secure by default - uses STANDARD level.
 */
export const DEFAULT_CONFIG: SanitizationConfig = {
  level: SanitizationLevel.STANDARD,
  maxContentLength: 10000, // 10KB max per field
  maxDepth: 20,
  customPatterns: [],
  customSensitiveFields: [],
  logWarnings: true,
  includeRedactionHints: true,
  isProduction: process.env.NODE_ENV === 'production',
};

/**
 * Build sanitization configuration from environment variables.
 */
export function buildConfigFromEnv(
  overrides: Partial<SanitizationConfig> = {}
): SanitizationConfig {
  const envLevel = process.env.PAYLOAD_LOG_SANITIZATION_LEVEL?.toLowerCase();
  const envMaxLength = process.env.PAYLOAD_LOG_MAX_CONTENT_LENGTH;
  const envIncludeHints = process.env.PAYLOAD_LOG_INCLUDE_HINTS;
  const envCustomFields = process.env.PAYLOAD_LOG_CUSTOM_FIELDS;
  const isProduction = process.env.NODE_ENV === 'production';
  
  let level = DEFAULT_CONFIG.level;
  if (envLevel && Object.values(SanitizationLevel).includes(envLevel as SanitizationLevel)) {
    level = envLevel as SanitizationLevel;
  }
  
  // CRITICAL: Production environment forces minimum STANDARD level
  if (isProduction && levelToNumber(level) < levelToNumber(SanitizationLevel.STANDARD)) {
    log.warn(
      'Production environment detected. ' +
      `Overriding sanitization level from ${level} to ${SanitizationLevel.STANDARD}. ` +
      'Disable this protection only if you understand the security implications.'
    );
    level = SanitizationLevel.STANDARD;
  }
  
  const customSensitiveFields: string[] = envCustomFields
    ? envCustomFields.split(',').map(f => f.trim()).filter(Boolean)
    : [];
  
  return {
    ...DEFAULT_CONFIG,
    level,
    maxContentLength: envMaxLength ? parseInt(envMaxLength, 10) : DEFAULT_CONFIG.maxContentLength,
    includeRedactionHints: envIncludeHints === 'false' ? false : DEFAULT_CONFIG.includeRedactionHints,
    customSensitiveFields,
    isProduction,
    ...overrides,
  };
}

/**
 * Convert sanitization level to numeric value for comparison.
 */
function levelToNumber(level: SanitizationLevel): number {
  const levels: Record<SanitizationLevel, number> = {
    [SanitizationLevel.NONE]: 0,
    [SanitizationLevel.MINIMAL]: 1,
    [SanitizationLevel.STANDARD]: 2,
    [SanitizationLevel.PARANOID]: 3,
  };
  return levels[level];
}

// =============================================================================
// SANITIZER CLASS
// =============================================================================

/**
 * Main sanitizer class providing payload sanitization functionality.
 */
export class PayloadSanitizer {
  private readonly config: SanitizationConfig;
  private readonly allPatterns: SecretPattern[];
  private readonly allSensitiveFields: Set<string>;
  
  constructor(config: Partial<SanitizationConfig> = {}) {
    this.config = buildConfigFromEnv(config);
    
    // Combine built-in patterns with custom patterns
    this.allPatterns = [
      ...SECRET_PATTERNS,
      ...this.config.customPatterns,
    ].filter(p => levelToNumber(p.minLevel) <= levelToNumber(this.config.level));
    
    // Combine built-in sensitive fields with custom fields
    this.allSensitiveFields = new Set([
      ...SENSITIVE_FIELD_NAMES,
      ...this.config.customSensitiveFields.map(f => f.toLowerCase()),
    ]);
    
    // Log initialization in non-production
    if (this.config.logWarnings && !this.config.isProduction) {
      log.info(
        `Payload sanitizer initialized: level=${this.config.level}, ` +
        `patterns=${this.allPatterns.length}, sensitiveFields=${this.allSensitiveFields.size}`
      );
    }
  }
  
  /**
   * Get the current sanitization level.
   */
  getLevel(): SanitizationLevel {
    return this.config.level;
  }
  
  /**
   * Main sanitization entry point.
   */
  sanitize(data: unknown): SanitizationResult {
    // Short-circuit for NONE level (with warning)
    if (this.config.level === SanitizationLevel.NONE) {
      if (this.config.logWarnings) {
        log.warn(
          'Sanitization is DISABLED. ' +
          'Sensitive data may be logged in plaintext. ' +
          'This should NEVER be used in production.'
        );
      }
      return {
        sanitized: data,
        redactionCount: 0,
        detectedTypes: [],
        wasTruncated: false,
        warnings: ['Sanitization disabled - sensitive data may be exposed'],
      };
    }
    
    const stats: SanitizationStats = {
      totalRedactions: 0,
      byType: {},
      fieldsRemoved: [],
      truncatedFields: [],
    };
    
    const warnings: string[] = [];
    
    try {
      const sanitized = this.sanitizeValue(data, '', 0, stats);
      
      // Generate warnings for detected sensitive data
      if (stats.totalRedactions > 0) {
        warnings.push(
          `Redacted ${stats.totalRedactions} instances of sensitive data`
        );
      }
      if (stats.fieldsRemoved.length > 0) {
        warnings.push(
          `Removed sensitive fields: ${stats.fieldsRemoved.slice(0, 5).join(', ')}` +
          (stats.fieldsRemoved.length > 5 ? ` (+${stats.fieldsRemoved.length - 5} more)` : '')
        );
      }
      
      return {
        sanitized,
        redactionCount: stats.totalRedactions,
        detectedTypes: Object.keys(stats.byType),
        wasTruncated: stats.truncatedFields.length > 0,
        warnings,
      };
    } catch (error) {
      // On error, return a safe fallback
      const errorMessage = error instanceof Error ? error.message : 'Unknown error';
      log.error(`Error during sanitization: ${errorMessage}`);
      
      return {
        sanitized: '[SANITIZATION_ERROR: Data could not be safely processed]',
        redactionCount: 0,
        detectedTypes: [],
        wasTruncated: false,
        warnings: [`Sanitization error: ${errorMessage}`],
      };
    }
  }
  
  /**
   * Recursively sanitize a value based on its type.
   */
  private sanitizeValue(
    value: unknown,
    path: string,
    depth: number,
    stats: SanitizationStats
  ): unknown {
    // Depth limit protection
    if (depth > this.config.maxDepth) {
      return this.redact('MAX_DEPTH_EXCEEDED', stats);
    }
    
    // Handle null/undefined
    if (value === null || value === undefined) {
      return value;
    }
    
    // Handle primitives
    if (typeof value === 'string') {
      return this.sanitizeString(value, path, stats);
    }
    
    if (typeof value === 'number' || typeof value === 'boolean') {
      return value;
    }
    
    // Handle arrays
    if (Array.isArray(value)) {
      return value.map((item, index) =>
        this.sanitizeValue(item, `${path}[${index}]`, depth + 1, stats)
      );
    }
    
    // Handle objects
    if (typeof value === 'object') {
      return this.sanitizeObject(value as Record<string, unknown>, path, depth, stats);
    }
    
    // Handle functions and other types - redact
    return this.redact('UNSUPPORTED_TYPE', stats);
  }
  
  /**
   * Sanitize an object, filtering sensitive fields and recursing into values.
   */
  private sanitizeObject(
    obj: Record<string, unknown>,
    path: string,
    depth: number,
    stats: SanitizationStats
  ): Record<string, unknown> {
    const result: Record<string, unknown> = {};
    
    for (const [key, value] of Object.entries(obj)) {
      const fullPath = path ? `${path}.${key}` : key;
      const normalizedKey = key.toLowerCase().replace(/[-_]/g, '');
      
      // Check if this is a sensitive field name
      if (this.isSensitiveField(normalizedKey)) {
        stats.fieldsRemoved.push(fullPath);
        stats.totalRedactions++;
        result[key] = this.redact('SENSITIVE_FIELD', stats, false);
        continue;
      }
      
      // Check if this is a system prompt field (needs extra scrutiny)
      const isSystemPrompt = SYSTEM_PROMPT_FIELDS.has(normalizedKey);
      
      // Recursively sanitize the value
      let sanitizedValue = this.sanitizeValue(value, fullPath, depth + 1, stats);
      
      // For system prompts in PARANOID mode, apply extra sanitization
      if (isSystemPrompt && 
          this.config.level === SanitizationLevel.PARANOID &&
          typeof sanitizedValue === 'string') {
        // Truncate system prompts more aggressively in paranoid mode
        const maxPromptLength = Math.min(500, this.config.maxContentLength);
        if (sanitizedValue.length > maxPromptLength) {
          sanitizedValue = sanitizedValue.substring(0, maxPromptLength) + 
            this.redactSuffix('TRUNCATED_SYSTEM_PROMPT');
          stats.truncatedFields.push(fullPath);
        }
      }
      
      result[key] = sanitizedValue;
    }
    
    return result;
  }
  
  /**
   * Sanitize a string value by applying all applicable patterns.
   */
  private sanitizeString(
    value: string,
    path: string,
    stats: SanitizationStats
  ): string {
    let result = value;
    
    // Apply all matching patterns
    for (const pattern of this.allPatterns) {
      // Reset regex lastIndex for global patterns
      pattern.pattern.lastIndex = 0;
      
      if (pattern.pattern.test(result)) {
        // Reset again for replacement
        pattern.pattern.lastIndex = 0;
        
        const beforeLength = result.length;
        result = result.replace(pattern.pattern, () => {
          stats.totalRedactions++;
          stats.byType[pattern.name] = (stats.byType[pattern.name] || 0) + 1;
          return this.redactInline(pattern.name);
        });
        
        if (this.config.logWarnings && result.length !== beforeLength) {
          // Only log in development and for significant detections
          if (!this.config.isProduction) {
            log.debug(`Detected ${pattern.name} at path: ${path || 'root'}`);
          }
        }
      }
    }
    
    // Apply length truncation
    if (this.config.maxContentLength > 0 && result.length > this.config.maxContentLength) {
      result = result.substring(0, this.config.maxContentLength) + 
        this.redactSuffix('TRUNCATED');
      stats.truncatedFields.push(path);
    }
    
    return result;
  }
  
  /**
   * Check if a field name indicates sensitive data.
   */
  private isSensitiveField(normalizedKey: string): boolean {
    // Direct match
    if (this.allSensitiveFields.has(normalizedKey)) {
      return true;
    }
    
    // Check for partial matches (e.g., "userPassword" contains "password")
    for (const sensitiveField of this.allSensitiveFields) {
      if (normalizedKey.includes(sensitiveField)) {
        return true;
      }
    }
    
    return false;
  }
  
  /**
   * Generate a redaction placeholder.
   */
  private redact(type: string, stats: SanitizationStats, incrementCount = true): string {
    if (incrementCount) {
      stats.totalRedactions++;
      stats.byType[type] = (stats.byType[type] || 0) + 1;
    }
    
    if (this.config.includeRedactionHints) {
      return `[REDACTED:${type}]`;
    }
    return '[REDACTED]';
  }
  
  /**
   * Generate an inline redaction (for pattern replacement).
   */
  private redactInline(type: string): string {
    if (this.config.includeRedactionHints) {
      return `[REDACTED:${type}]`;
    }
    return '[REDACTED]';
  }
  
  /**
   * Generate a redaction suffix (for truncation).
   */
  private redactSuffix(type: string): string {
    if (this.config.includeRedactionHints) {
      return `...[${type}]`;
    }
    return '...[TRUNCATED]';
  }
}

// =============================================================================
// CONVENIENCE FUNCTIONS
// =============================================================================

/**
 * Global sanitizer instance with default configuration.
 */
let globalSanitizer: PayloadSanitizer | null = null;

/**
 * Get or create the global sanitizer instance.
 */
export function getGlobalSanitizer(): PayloadSanitizer {
  if (!globalSanitizer) {
    globalSanitizer = new PayloadSanitizer();
  }
  return globalSanitizer;
}

/**
 * Reset the global sanitizer (useful for testing).
 */
export function resetGlobalSanitizer(): void {
  globalSanitizer = null;
}

/**
 * Convenience function to sanitize data using the global sanitizer.
 */
export function sanitizePayload(data: unknown): unknown {
  return getGlobalSanitizer().sanitize(data).sanitized;
}

/**
 * Convenience function to sanitize data and get full result.
 */
export function sanitizePayloadFull(data: unknown): SanitizationResult {
  return getGlobalSanitizer().sanitize(data);
}

// Export for testing
export const __testing = {
  levelToNumber,
  SECRET_PATTERNS,
  SENSITIVE_FIELD_NAMES,
  SYSTEM_PROMPT_FIELDS,
};