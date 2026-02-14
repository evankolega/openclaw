/**
 * Environment Variable Security Validation
 * 
 * Implements CWE-20 mitigation through strict whitelist approach.
 * 
 * Security Model:
 * - Only explicitly allowed variables pass through
 * - All allowed variables have value validation
 * - Three trust tiers: SAFE, RESTRICTED, CUSTOM
 * 
 * @see https://cwe.mitre.org/data/definitions/20.html
 */

// =============================================================================
// Types and Interfaces
// =============================================================================

export interface EnvValidationResult {
  /** Whether the variable passed validation */
  allowed: boolean;
  /** The validated/sanitized value (if allowed) */
  value?: string;
  /** Reason for rejection (if not allowed) */
  reason?: EnvRejectionReason;
  /** Security category of the variable */
  category?: EnvCategory;
}

export interface EnvValidationConfig {
  /** Additional variables to allow (use with caution) */
  additionalAllowed?: Map<string, ValueValidator>;
  /** Maximum length for any environment variable value */
  maxValueLength?: number;
  /** Whether to log rejected variables */
  logRejections?: boolean;
  /** Custom logger function */
  logger?: (event: EnvSecurityEvent) => void;
  /** Strict mode - reject on any validation warning */
  strictMode?: boolean;
}

export interface EnvSecurityEvent {
  timestamp: Date;
  eventType: 'REJECTED' | 'ALLOWED' | 'SANITIZED';
  variableName: string;
  reason?: EnvRejectionReason;
  category?: EnvCategory;
  /** Hash of value for correlation without exposing sensitive data */
  valueHash?: string;
}

export type EnvRejectionReason =
  | 'NOT_IN_WHITELIST'
  | 'VALUE_TOO_LONG'
  | 'INVALID_CHARACTERS'
  | 'DANGEROUS_PATTERN'
  | 'EMPTY_VALUE'
  | 'NULL_BYTES'
  | 'SHELL_METACHARACTERS'
  | 'PATH_TRAVERSAL'
  | 'VALUE_VALIDATION_FAILED';

export type EnvCategory =
  | 'IDENTITY'      // User identity variables
  | 'TERMINAL'      // Terminal and display
  | 'LOCALE'        // Locale settings (restricted)
  | 'PATHS'         // Safe path variables
  | 'OPERATIONAL'   // Operational settings
  | 'CUSTOM';       // User-defined additions

type ValueValidator = (value: string) => ValidationResult;

interface ValidationResult {
  valid: boolean;
  sanitized?: string;
  warning?: string;
}

// =============================================================================
// Constants - The Whitelist
// =============================================================================

/**
 * SAFE_ENV_VARS: Variables that are safe to pass through with basic validation
 * These have minimal security implications when set to arbitrary values
 */
const SAFE_ENV_VARS: ReadonlyMap<string, { category: EnvCategory; validator: ValueValidator }> = new Map([
  // Identity - typically set by the system
  ['USER', { category: 'IDENTITY', validator: validateIdentifier }],
  ['LOGNAME', { category: 'IDENTITY', validator: validateIdentifier }],
  ['USERNAME', { category: 'IDENTITY', validator: validateIdentifier }],
  
  // Terminal settings - limited impact
  ['TERM', { category: 'TERMINAL', validator: validateTerminal }],
  ['COLORTERM', { category: 'TERMINAL', validator: validateTerminal }],
  ['TERM_PROGRAM', { category: 'TERMINAL', validator: validateTerminal }],
  ['TERM_PROGRAM_VERSION', { category: 'TERMINAL', validator: validateVersion }],
  ['COLUMNS', { category: 'TERMINAL', validator: validateNumeric }],
  ['LINES', { category: 'TERMINAL', validator: validateNumeric }],
  
  // Color support indicators
  ['FORCE_COLOR', { category: 'TERMINAL', validator: validateBoolean }],
  ['NO_COLOR', { category: 'TERMINAL', validator: validateBoolean }],
  ['CLICOLOR', { category: 'TERMINAL', validator: validateBoolean }],
  ['CLICOLOR_FORCE', { category: 'TERMINAL', validator: validateBoolean }],
  
  // Shell identification (read-only, not execution)
  ['SHELL', { category: 'IDENTITY', validator: validateShellPath }],
  
  // SSH connection info (useful for context, not dangerous)
  ['SSH_TTY', { category: 'TERMINAL', validator: validateDevicePath }],
  ['SSH_CONNECTION', { category: 'OPERATIONAL', validator: validateSshConnection }],
  
  // Operational - affects behavior but not code execution
  ['SHLVL', { category: 'OPERATIONAL', validator: validateNumeric }],
  ['PWD', { category: 'PATHS', validator: validateAbsolutePath }],
  ['OLDPWD', { category: 'PATHS', validator: validateAbsolutePath }],
  
  // Safe display variable (for X11 forwarding context)
  ['DISPLAY', { category: 'TERMINAL', validator: validateDisplay }],
]);

/**
 * RESTRICTED_ENV_VARS: Variables that need extra-careful validation
 * These have potential security implications but may be legitimately needed
 */
const RESTRICTED_ENV_VARS: ReadonlyMap<string, { category: EnvCategory; validator: ValueValidator }> = new Map([
  // HOME - needed for many operations but could be used for attacks
  // Validate it's an absolute path without traversal
  ['HOME', { category: 'PATHS', validator: validateHomePath }],
  
  // Locale - can affect parsing, only allow safe values
  ['LANG', { category: 'LOCALE', validator: validateLocale }],
  ['LC_ALL', { category: 'LOCALE', validator: validateLocale }],
  ['LC_CTYPE', { category: 'LOCALE', validator: validateLocale }],
  
  // Timezone - can affect date parsing, only allow valid zones
  ['TZ', { category: 'OPERATIONAL', validator: validateTimezone }],
]);

// Combined set for efficient lookup
const ALL_ALLOWED_VARS = new Set([
  ...SAFE_ENV_VARS.keys(),
  ...RESTRICTED_ENV_VARS.keys(),
]);

// =============================================================================
// Value Validators
// =============================================================================

/**
 * Base validation applied to ALL values before specific validators
 */
function baseValidation(value: string, maxLength: number): ValidationResult {
  // Check for null bytes (environment injection)
  if (value.includes('\0')) {
    return { valid: false };
  }
  
  // Check for newlines (can break parsing in some contexts)
  if (value.includes('\n') || value.includes('\r')) {
    return { valid: false };
  }
  
  // Length check
  if (value.length > maxLength) {
    return { valid: false };
  }
  
  // Check for shell metacharacters that could cause issues
  // Note: This is conservative - some contexts might allow these
  const dangerousPatterns = [
    /\$\(/,      // Command substitution
    /`/,         // Backtick command substitution
    /\$\{/,      // Variable expansion
    /;\s*\w/,    // Command chaining
    /\|\s*\w/,   // Piping
    /&&\s*\w/,   // AND chaining
    /\|\|\s*\w/, // OR chaining
    />\s*\//,    // Redirection to absolute path
    /<\s*\//,    // Input from absolute path
  ];
  
  for (const pattern of dangerousPatterns) {
    if (pattern.test(value)) {
      return { valid: false };
    }
  }
  
  return { valid: true };
}

function validateIdentifier(value: string): ValidationResult {
  // Username/identifier: alphanumeric, underscore, hyphen, limited length
  if (!/^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$/.test(value)) {
    return { valid: false };
  }
  return { valid: true };
}

function validateTerminal(value: string): ValidationResult {
  // Terminal names: alphanumeric, hyphen, limited set
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(value)) {
    return { valid: false };
  }
  return { valid: true };
}

function validateVersion(value: string): ValidationResult {
  // Version strings: digits, dots, alphanumeric suffixes
  if (!/^[a-zA-Z0-9._-]{1,32}$/.test(value)) {
    return { valid: false };
  }
  return { valid: true };
}

function validateNumeric(value: string): ValidationResult {
  // Numeric values (including negative)
  if (!/^-?\d{1,10}$/.test(value)) {
    return { valid: false };
  }
  const num = parseInt(value, 10);
  if (isNaN(num) || num < -2147483648 || num > 2147483647) {
    return { valid: false };
  }
  return { valid: true };
}

function validateBoolean(value: string): ValidationResult {
  // Boolean-ish values
  const normalized = value.toLowerCase();
  if (!['0', '1', 'true', 'false', 'yes', 'no', ''].includes(normalized)) {
    return { valid: false };
  }
  return { valid: true };
}

function validateShellPath(value: string): ValidationResult {
  // Shell path: must be absolute, only allow known safe shells
  const allowedShells = [
    '/bin/sh', '/bin/bash', '/bin/zsh', '/bin/fish', '/bin/dash',
    '/usr/bin/sh', '/usr/bin/bash', '/usr/bin/zsh', '/usr/bin/fish',
    '/usr/local/bin/bash', '/usr/local/bin/zsh', '/usr/local/bin/fish',
    '/opt/homebrew/bin/bash', '/opt/homebrew/bin/zsh', '/opt/homebrew/bin/fish',
  ];
  
  if (!allowedShells.includes(value)) {
    return { valid: false };
  }
  return { valid: true };
}

function validateDevicePath(value: string): ValidationResult {
  // Device paths like /dev/pts/0
  if (!/^\/dev\/[a-zA-Z0-9/]{1,32}$/.test(value)) {
    return { valid: false };
  }
  return { valid: true };
}

function validateSshConnection(value: string): ValidationResult {
  // SSH_CONNECTION format: "client_ip client_port server_ip server_port"
  if (!/^[\d.:a-fA-F]+ \d+ [\d.:a-fA-F]+ \d+$/.test(value)) {
    return { valid: false };
  }
  return { valid: true };
}

function validateAbsolutePath(value: string): ValidationResult {
  // Absolute path without traversal
  if (!value.startsWith('/')) {
    return { valid: false };
  }
  
  // Block path traversal
  if (value.includes('..') || value.includes('./')) {
    return { valid: false };
  }
  
  // Only allow safe characters in paths
  if (!/^[a-zA-Z0-9/_.-]{1,4096}$/.test(value)) {
    return { valid: false };
  }
  
  return { valid: true };
}

function validateHomePath(value: string): ValidationResult {
  // HOME must be under /home, /Users, or /root only
  const baseResult = validateAbsolutePath(value);
  if (!baseResult.valid) {
    return baseResult;
  }
  
  const validPrefixes = ['/home/', '/Users/', '/root'];
  const hasValidPrefix = validPrefixes.some(prefix => 
    value === prefix.replace(/\/$/, '') || value.startsWith(prefix)
  );
  
  if (!hasValidPrefix) {
    return { valid: false };
  }
  
  return { valid: true };
}

function validateDisplay(value: string): ValidationResult {
  // DISPLAY format: [host]:display[.screen]
  // Examples: :0, :0.0, localhost:0, 192.168.1.1:0
  if (!/^([a-zA-Z0-9._-]+)?:\d{1,3}(\.\d{1,3})?$/.test(value)) {
    return { valid: false };
  }
  return { valid: true };
}

function validateLocale(value: string): ValidationResult {
  // Locale format: language[_territory][.codeset][@modifier]
  // Examples: en_US.UTF-8, C, POSIX, C.UTF-8
  const validLocales = [
    'C', 'POSIX', 'C.UTF-8',
    // Common safe locales - this could be expanded
  ];
  
  if (validLocales.includes(value)) {
    return { valid: true };
  }
  
  // Pattern for standard locale format
  if (/^[a-z]{2}_[A-Z]{2}(\.UTF-8)?$/.test(value)) {
    return { valid: true };
  }
  
  return { valid: false };
}

function validateTimezone(value: string): ValidationResult {
  // Timezone: Either a known zone name or offset
  // Examples: UTC, America/New_York, EST, +0500
  
  // Simple offset format
  if (/^[+-]\d{4}$/.test(value)) {
    return { valid: true };
  }
  
  // Named timezone (Olson format)
  if (/^[A-Z][a-zA-Z_]+\/[A-Za-z_]+$/.test(value)) {
    return { valid: true };
  }
  
  // Simple abbreviations
  const simpleZones = ['UTC', 'GMT', 'EST', 'PST', 'CST', 'MST', 'EDT', 'PDT', 'CDT', 'MDT'];
  if (simpleZones.includes(value)) {
    return { valid: true };
  }
  
  return { valid: false };
}

// =============================================================================
// Main Validation Functions
// =============================================================================

const DEFAULT_CONFIG: Required<EnvValidationConfig> = {
  additionalAllowed: new Map(),
  maxValueLength: 8192,
  logRejections: true,
  logger: defaultLogger,
  strictMode: true,
};

function defaultLogger(event: EnvSecurityEvent): void {
  const level = event.eventType === 'REJECTED' ? 'warn' : 'debug';
  console[level](`[EnvValidation] ${event.eventType}: ${event.variableName}`, {
    reason: event.reason,
    category: event.category,
    timestamp: event.timestamp.toISOString(),
  });
}

function hashValue(value: string): string {
  // Simple hash for logging correlation without exposing values
  let hash = 0;
  for (let i = 0; i < value.length; i++) {
    const char = value.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash;
  }
  return hash.toString(16);
}

/**
 * Validates a single environment variable
 */
export function validateEnvVar(
  name: string,
  value: string,
  config: EnvValidationConfig = {}
): EnvValidationResult {
  const mergedConfig: Required<EnvValidationConfig> = { ...DEFAULT_CONFIG, ...config };
  const { maxValueLength, logRejections, logger, additionalAllowed, strictMode } = mergedConfig;
  
  const logEvent = (
    eventType: EnvSecurityEvent['eventType'],
    reason?: EnvRejectionReason,
    category?: EnvCategory
  ) => {
    if (logRejections) {
      logger({
        timestamp: new Date(),
        eventType,
        variableName: name,
        reason,
        category,
        valueHash: hashValue(value),
      });
    }
  };
  
  // Step 1: Check if variable name is in whitelist
  let varConfig = SAFE_ENV_VARS.get(name) || RESTRICTED_ENV_VARS.get(name);
  let isCustom = false;
  
  if (!varConfig && additionalAllowed.has(name)) {
    varConfig = { category: 'CUSTOM' as EnvCategory, validator: additionalAllowed.get(name)! };
    isCustom = true;
  }
  
  if (!varConfig) {
    logEvent('REJECTED', 'NOT_IN_WHITELIST');
    return { allowed: false, reason: 'NOT_IN_WHITELIST' };
  }
  
  // Step 2: Base validation (applies to all variables)
  const baseResult = baseValidation(value, maxValueLength);
  if (!baseResult.valid) {
    // Determine specific reason
    let reason: EnvRejectionReason = 'VALUE_VALIDATION_FAILED';
    if (value.includes('\0')) reason = 'NULL_BYTES';
    else if (value.includes('\n') || value.includes('\r')) reason = 'INVALID_CHARACTERS';
    else if (value.length > maxValueLength) reason = 'VALUE_TOO_LONG';
    else reason = 'SHELL_METACHARACTERS';
    
    logEvent('REJECTED', reason, varConfig.category);
    return { allowed: false, reason, category: varConfig.category };
  }
  
  // Step 3: Variable-specific validation
  const specificResult = varConfig.validator(value);
  if (!specificResult.valid) {
    logEvent('REJECTED', 'VALUE_VALIDATION_FAILED', varConfig.category);
    return { 
      allowed: false, 
      reason: 'VALUE_VALIDATION_FAILED', 
      category: varConfig.category 
    };
  }
  
  // Step 4: Handle warnings in strict mode
  if (strictMode && specificResult.warning) {
    logEvent('REJECTED', 'VALUE_VALIDATION_FAILED', varConfig.category);
    return { 
      allowed: false, 
      reason: 'VALUE_VALIDATION_FAILED', 
      category: varConfig.category 
    };
  }
  
  // Step 5: Success - use sanitized value if provided
  const finalValue = specificResult.sanitized ?? value;
  
  if (specificResult.sanitized) {
    logEvent('SANITIZED', undefined, varConfig.category);
  } else {
    logEvent('ALLOWED', undefined, varConfig.category);
  }
  
  return {
    allowed: true,
    value: finalValue,
    category: varConfig.category,
  };
}

/**
 * Validates and filters an entire environment object
 */
export function validateHostEnv(
  env: Record<string, string | undefined>,
  config: EnvValidationConfig = {}
): Record<string, string> {
  const validatedEnv: Record<string, string> = {};
  const rejections: Array<{ name: string; reason: EnvRejectionReason }> = [];
  
  for (const [name, value] of Object.entries(env)) {
    // Skip undefined values
    if (value === undefined) {
      continue;
    }
    
    const result = validateEnvVar(name, value, config);
    
    if (result.allowed && result.value !== undefined) {
      validatedEnv[name] = result.value;
    } else if (!result.allowed && result.reason) {
      rejections.push({ name, reason: result.reason });
    }
  }
  
  // Log summary if there were rejections
  if (rejections.length > 0 && config.logRejections !== false) {
    const summary = rejections.reduce((acc, { reason }) => {
      acc[reason] = (acc[reason] || 0) + 1;
      return acc;
    }, {} as Record<string, number>);
    
    console.debug(`[EnvValidation] Filtered ${rejections.length} variables:`, summary);
  }
  
  return validatedEnv;
}

/**
 * Creates a custom validator configuration
 * Provides a safe way to extend the whitelist for specific use cases
 */
export function createEnvValidationConfig(
  options: {
    /** Map of additional variable names to their validators */
    extend?: Record<string, {
      pattern?: RegExp;
      maxLength?: number;
      allowedValues?: string[];
      customValidator?: (value: string) => boolean;
    }>;
    maxValueLength?: number;
    logRejections?: boolean;
    strictMode?: boolean;
  }
): EnvValidationConfig {
  const additionalAllowed = new Map<string, ValueValidator>();
  
  if (options.extend) {
    for (const [name, spec] of Object.entries(options.extend)) {
      const validator: ValueValidator = (value: string) => {
        // Length check
        if (spec.maxLength && value.length > spec.maxLength) {
          return { valid: false };
        }
        
        // Allowed values check
        if (spec.allowedValues && !spec.allowedValues.includes(value)) {
          return { valid: false };
        }
        
        // Pattern check
        if (spec.pattern && !spec.pattern.test(value)) {
          return { valid: false };
        }
        
        // Custom validator
        if (spec.customValidator && !spec.customValidator(value)) {
          return { valid: false };
        }
        
        return { valid: true };
      };
      
      additionalAllowed.set(name, validator);
    }
  }
  
  return {
    additionalAllowed,
    maxValueLength: options.maxValueLength,
    logRejections: options.logRejections,
    strictMode: options.strictMode,
  };
}

// =============================================================================
// Utility Functions
// =============================================================================

/**
 * Returns the list of allowed variable names for documentation/debugging
 */
export function getAllowedVariableNames(): string[] {
  return Array.from(ALL_ALLOWED_VARS);
}

/**
 * Check if a variable name is allowed without validating its value
 */
export function isVariableNameAllowed(
  name: string, 
  config: EnvValidationConfig = {}
): boolean {
  return ALL_ALLOWED_VARS.has(name) || 
         (config.additionalAllowed?.has(name) ?? false);
}