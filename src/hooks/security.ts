/**
 * Security utilities for hook module loading
 * 
 * This module provides path validation to prevent CWE-94 (Code Injection)
 * vulnerabilities in dynamic module loading. All paths must be validated
 * before being passed to dynamic import().
 * 
 * Security Properties:
 * - Paths are canonicalized to resolve symlinks and traversal sequences
 * - Paths are validated against an allowlist of base directories
 * - File extensions are restricted to executable module types
 * - Validation happens synchronously to prevent TOCTOU issues
 */

import fs from "node:fs";
import path from "node:path";

/**
 * Allowed file extensions for hook modules.
 * Restricted to JavaScript/TypeScript module types only.
 */
const ALLOWED_EXTENSIONS = new Set([".js", ".mjs", ".ts", ".mts"]);

/**
 * Branded type for validated paths to provide compile-time safety.
 * A ValidatedModulePath has been verified to be within allowed directories.
 */
export type ValidatedModulePath = string & { readonly __brand: "ValidatedModulePath" };

/**
 * Result of path validation - either success with validated path or failure with reason.
 */
export type PathValidationResult =
  | { valid: true; path: ValidatedModulePath }
  | { valid: false; reason: PathValidationError };

/**
 * Enumeration of validation failure reasons.
 * These are safe to log as they don't expose sensitive path information.
 */
export enum PathValidationError {
  PATH_EMPTY = "PATH_EMPTY",
  PATH_NOT_ABSOLUTE = "PATH_NOT_ABSOLUTE",
  PATH_OUTSIDE_ALLOWED_DIRS = "PATH_OUTSIDE_ALLOWED_DIRS",
  PATH_TRAVERSAL_DETECTED = "PATH_TRAVERSAL_DETECTED",
  INVALID_EXTENSION = "INVALID_EXTENSION",
  FILE_NOT_FOUND = "FILE_NOT_FOUND",
  SYMLINK_ESCAPE = "SYMLINK_ESCAPE",
  RESOLUTION_FAILED = "RESOLUTION_FAILED",
}

/**
 * Human-readable descriptions for validation errors.
 * Used for logging - intentionally generic to avoid information disclosure.
 */
const ERROR_DESCRIPTIONS: Record<PathValidationError, string> = {
  [PathValidationError.PATH_EMPTY]: "Module path is empty or undefined",
  [PathValidationError.PATH_NOT_ABSOLUTE]: "Module path must be absolute",
  [PathValidationError.PATH_OUTSIDE_ALLOWED_DIRS]: "Module path is outside allowed directories",
  [PathValidationError.PATH_TRAVERSAL_DETECTED]: "Path traversal sequence detected",
  [PathValidationError.INVALID_EXTENSION]: "Module has disallowed file extension",
  [PathValidationError.FILE_NOT_FOUND]: "Module file does not exist",
  [PathValidationError.SYMLINK_ESCAPE]: "Symlink resolves outside allowed directories",
  [PathValidationError.RESOLUTION_FAILED]: "Failed to resolve module path",
};

/**
 * Get a safe, loggable description of a validation error.
 */
export function getErrorDescription(error: PathValidationError): string {
  return ERROR_DESCRIPTIONS[error] ?? "Unknown validation error";
}

/**
 * Configuration for the path validator.
 */
export interface PathValidatorConfig {
  /** List of allowed base directories for module loading */
  allowedBaseDirs: readonly string[];
  /** Whether to follow and validate symlinks (default: true) */
  resolveSymlinks?: boolean;
  /** Additional allowed extensions beyond defaults */
  additionalExtensions?: readonly string[];
}

/**
 * Validates and canonicalizes a module path for safe dynamic import.
 * 
 * This function implements defense-in-depth with multiple validation layers:
 * 1. Input sanitization (empty/null checks)
 * 2. Path canonicalization (resolves .., symlinks)
 * 3. Directory containment check (must be within allowed dirs)
 * 4. Extension validation (must be allowed module type)
 * 5. Existence check (file must exist)
 * 
 * @param inputPath - The path to validate (can be relative or absolute)
 * @param config - Validation configuration including allowed directories
 * @returns Validation result with either the safe path or failure reason
 * 
 * @example
 * ```typescript
 * const result = validateModulePath(handlerPath, {
 *   allowedBaseDirs: [bundledHooksDir, managedHooksDir]
 * });
 * 
 * if (result.valid) {
 *   const module = await import(pathToFileURL(result.path).href);
 * } else {
 *   logger.warn(`Invalid module path: ${getErrorDescription(result.reason)}`);
 * }
 * ```
 */
export function validateModulePath(
  inputPath: string | undefined | null,
  config: PathValidatorConfig,
): PathValidationResult {
  // Layer 1: Input sanitization
  if (!inputPath || typeof inputPath !== "string" || inputPath.trim() === "") {
    return { valid: false, reason: PathValidationError.PATH_EMPTY };
  }

  const trimmedPath = inputPath.trim();

  // Layer 2: Check for obvious path traversal attempts BEFORE resolution
  // This catches attempts even if they would fail resolution
  if (containsTraversalSequence(trimmedPath)) {
    return { valid: false, reason: PathValidationError.PATH_TRAVERSAL_DETECTED };
  }

  // Layer 3: Canonicalize the path
  let canonicalPath: string;
  try {
    // First resolve to absolute path
    const absolutePath = path.isAbsolute(trimmedPath) ? trimmedPath : path.resolve(trimmedPath);

    // Then resolve symlinks if configured (default: true)
    if (config.resolveSymlinks !== false) {
      // Use realpathSync to resolve symlinks - this also validates existence
      canonicalPath = fs.realpathSync(absolutePath);
    } else {
      // Just normalize without following symlinks
      canonicalPath = path.normalize(absolutePath);

      // Check existence separately
      if (!fs.existsSync(canonicalPath)) {
        return { valid: false, reason: PathValidationError.FILE_NOT_FOUND };
      }
    }
  } catch (error) {
    // realpathSync throws if file doesn't exist or can't be accessed
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return { valid: false, reason: PathValidationError.FILE_NOT_FOUND };
    }
    return { valid: false, reason: PathValidationError.RESOLUTION_FAILED };
  }

  // Layer 4: Validate extension
  const allowedExts = new Set([...ALLOWED_EXTENSIONS, ...(config.additionalExtensions ?? [])]);

  const ext = path.extname(canonicalPath).toLowerCase();
  if (!allowedExts.has(ext)) {
    return { valid: false, reason: PathValidationError.INVALID_EXTENSION };
  }

  // Layer 5: Validate directory containment
  // Canonicalize all allowed base directories for consistent comparison
  const canonicalAllowedDirs = config.allowedBaseDirs
    .map((dir) => {
      try {
        // Try to resolve symlinks in allowed dirs too
        return fs.existsSync(dir) ? fs.realpathSync(dir) : path.resolve(dir);
      } catch {
        return path.resolve(dir);
      }
    })
    .filter((dir) => dir.length > 0);

  const isWithinAllowedDir = canonicalAllowedDirs.some((allowedDir) => {
    // Ensure we're checking directory containment properly
    // The canonical path must start with the allowed dir followed by a separator
    // or be exactly the allowed dir (for files directly in the root)
    const normalizedAllowedDir = allowedDir.endsWith(path.sep) ? allowedDir : allowedDir + path.sep;

    return canonicalPath === allowedDir || canonicalPath.startsWith(normalizedAllowedDir);
  });

  if (!isWithinAllowedDir) {
    // Check if this was a symlink escape
    const originalResolved = path.resolve(trimmedPath);
    if (originalResolved !== canonicalPath) {
      return { valid: false, reason: PathValidationError.SYMLINK_ESCAPE };
    }
    return { valid: false, reason: PathValidationError.PATH_OUTSIDE_ALLOWED_DIRS };
  }

  // All validations passed - return the canonical path as validated
  return {
    valid: true,
    path: canonicalPath as ValidatedModulePath,
  };
}

/**
 * Checks if a path string contains traversal sequences.
 * This is a pre-resolution check to catch obvious attacks early.
 */
function containsTraversalSequence(pathStr: string): boolean {
  // Normalize path separators for consistent checking
  const normalized = pathStr.replace(/\\/g, "/");

  // Check for various traversal patterns
  const traversalPatterns = [
    /\.\.\//,     // Unix-style: ../
    /\.\.\\/,     // Windows-style: ..\
    /\.\.$/,      // Ends with ..
    /^\.\.$/,     // Just ..
    /%2e%2e/i,    // URL-encoded: %2e = .
    /%252e%252e/i, // Double-encoded
    /\.%2e/i,     // Mixed encoding
    /%2e\./i,     // Mixed encoding
    /\.\uFF0F\./i, // Unicode fullwidth solidus U+FF0F (／)
    /\.\u2215\./i, // Unicode division slash U+2215 (∕)
    /\.\uFF3C\./i, // Unicode fullwidth reverse solidus U+FF3C (＼)
  ];

  return traversalPatterns.some((pattern) => pattern.test(normalized));
}

/**
 * Validates an extra hooks directory path.
 * Extra directories have slightly different validation - they must be
 * directories themselves that can contain hooks.
 * 
 * @param dirPath - The directory path to validate
 * @param baseAllowedDirs - Directories within which extra dirs must be contained,
 *                          or undefined to allow any existing directory
 * @returns Validation result
 */
export function validateExtraHooksDir(
  dirPath: string | undefined | null,
  baseAllowedDirs?: readonly string[],
): PathValidationResult {
  if (!dirPath || typeof dirPath !== "string" || dirPath.trim() === "") {
    return { valid: false, reason: PathValidationError.PATH_EMPTY };
  }

  const trimmedPath = dirPath.trim();

  if (containsTraversalSequence(trimmedPath)) {
    return { valid: false, reason: PathValidationError.PATH_TRAVERSAL_DETECTED };
  }

  let canonicalPath: string;
  try {
    const absolutePath = path.isAbsolute(trimmedPath) ? trimmedPath : path.resolve(trimmedPath);

    canonicalPath = fs.realpathSync(absolutePath);

    // Verify it's a directory
    const stats = fs.statSync(canonicalPath);
    if (!stats.isDirectory()) {
      return { valid: false, reason: PathValidationError.FILE_NOT_FOUND };
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return { valid: false, reason: PathValidationError.FILE_NOT_FOUND };
    }
    return { valid: false, reason: PathValidationError.RESOLUTION_FAILED };
  }

  // If base allowed dirs specified, validate containment
  if (baseAllowedDirs && baseAllowedDirs.length > 0) {
    const canonicalAllowedDirs = baseAllowedDirs
      .map((dir) => {
        try {
          return fs.existsSync(dir) ? fs.realpathSync(dir) : path.resolve(dir);
        } catch {
          return path.resolve(dir);
        }
      })
      .filter((dir) => dir.length > 0);

    const isWithinAllowedDir = canonicalAllowedDirs.some((allowedDir) => {
      const normalizedAllowedDir = allowedDir.endsWith(path.sep) ? allowedDir : allowedDir + path.sep;

      return canonicalPath === allowedDir || canonicalPath.startsWith(normalizedAllowedDir);
    });

    if (!isWithinAllowedDir) {
      return { valid: false, reason: PathValidationError.PATH_OUTSIDE_ALLOWED_DIRS };
    }
  }

  return {
    valid: true,
    path: canonicalPath as ValidatedModulePath,
  };
}

/**
 * Creates a validator configured with specific allowed directories.
 * Useful for creating a reusable validator with consistent configuration.
 */
export function createModulePathValidator(config: PathValidatorConfig) {
  return {
    validate: (inputPath: string | undefined | null): PathValidationResult => {
      return validateModulePath(inputPath, config);
    },

    validateOrThrow: (inputPath: string | undefined | null): ValidatedModulePath => {
      const result = validateModulePath(inputPath, config);
      if (!result.valid) {
        throw new SecurityValidationError(result.reason, inputPath ?? "<empty>");
      }
      return result.path;
    },

    isValid: (inputPath: string | undefined | null): inputPath is string => {
      return validateModulePath(inputPath, config).valid;
    },
  };
}

/**
 * Custom error class for security validation failures.
 * Intentionally doesn't include the actual path in the message to prevent info disclosure.
 */
export class SecurityValidationError extends Error {
  public readonly code: PathValidationError;
  public readonly inputPath: string;

  constructor(code: PathValidationError, inputPath: string) {
    // Don't include the actual path in the error message for security
    super(`Module path validation failed: ${getErrorDescription(code)}`);
    this.name = "SecurityValidationError";
    this.code = code;
    // Store the path separately for internal logging if needed
    this.inputPath = inputPath;
  }
}