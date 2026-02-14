/**
 * Session Authorization Module
 * 
 * Implements CWE-639 fix by validating session ownership before granting access.
 * 
 * Session Key Structure:
 * - Format: `agent:{agentId}:{mainKey}`
 * - mainKey patterns:
 *   - `user:{userId}` - User-scoped session (strict ownership)
 *   - `openai-user:{userId}` - OpenAI-style user session (strict ownership)
 *   - `main` - Generic/shared session (restricted access)
 *   - `{arbitrary}` - Legacy patterns (policy-dependent)
 */

import type { GatewayAuthResult } from './auth.js';

// ============================================================================
// Types
// ============================================================================

export interface ParsedSessionKey {
  readonly raw: string;
  readonly agentId: string;
  readonly mainKey: string;
  readonly keyType: SessionKeyType;
  readonly scopedUserId: string | null;
}

export type SessionKeyType = 
  | 'user-scoped'      // agent:x:user:userId
  | 'openai-user'      // agent:x:openai-user:userId  
  | 'generic'          // agent:x:main
  | 'legacy';          // agent:x:anything-else

export interface SessionAuthorizationResult {
  readonly authorized: true;
  readonly sessionKey: string;
  readonly userId: string | null;
  readonly reason: string;
} | {
  readonly authorized: false;
  readonly error: SessionAuthorizationError;
}

export interface SessionAuthorizationError {
  readonly code: SessionErrorCode;
  readonly message: string;
  readonly requestedKey?: string;
  readonly authenticatedUser?: string;
}

export type SessionErrorCode = 
  | 'OWNERSHIP_VIOLATION'      // User trying to access another user's session
  | 'MISSING_USER_IDENTITY'    // Auth method doesn't provide user info
  | 'INVALID_SESSION_KEY'      // Malformed session key
  | 'GENERIC_SESSION_DENIED';  // Policy denies access to generic sessions

export interface SessionAuthorizationOptions {
  /** Allow token/password auth to access any session (admin mode) */
  readonly allowAdminAccess?: boolean;
  /** Allow access to generic (non-user-scoped) sessions */
  readonly allowGenericSessions?: boolean;
  /** Default agent ID when creating new sessions */
  readonly defaultAgentId?: string;
}

const DEFAULT_OPTIONS: Required<SessionAuthorizationOptions> = {
  allowAdminAccess: false,  // Secure by default
  allowGenericSessions: false,  // Secure by default
  defaultAgentId: 'main',
};

// ============================================================================
// Session Key Parsing
// ============================================================================

/**
 * Parses a session key into its component parts.
 * 
 * @example
 * parseSessionKey('agent:main:user:alice')
 * // => { agentId: 'main', mainKey: 'user:alice', keyType: 'user-scoped', scopedUserId: 'alice' }
 * 
 * parseSessionKey('agent:workspace1:main')
 * // => { agentId: 'workspace1', mainKey: 'main', keyType: 'generic', scopedUserId: null }
 */
export function parseSessionKey(sessionKey: string): ParsedSessionKey | null {
  // Validate basic structure
  if (!sessionKey || typeof sessionKey !== 'string') {
    return null;
  }

  const trimmed = sessionKey.trim();
  if (!trimmed.startsWith('agent:')) {
    return null;
  }

  // Split into parts: agent:{agentId}:{rest...}
  const parts = trimmed.split(':');
  if (parts.length < 3) {
    return null;
  }

  const [_prefix, agentId, ...mainKeyParts] = parts;
  
  if (!agentId) {
    return null;
  }

  const mainKey = mainKeyParts.join(':');
  if (!mainKey) {
    return null;
  }

  // Determine key type and extract scoped user
  const { keyType, scopedUserId } = classifyMainKey(mainKey);

  return {
    raw: trimmed,
    agentId,
    mainKey,
    keyType,
    scopedUserId,
  };
}

/**
 * Classifies the main key portion and extracts user ID if present.
 */
function classifyMainKey(mainKey: string): { 
  keyType: SessionKeyType; 
  scopedUserId: string | null;
} {
  // Pattern: user:{userId}
  if (mainKey.startsWith('user:')) {
    const userId = mainKey.slice('user:'.length);
    if (userId) {
      return { keyType: 'user-scoped', scopedUserId: userId };
    }
  }

  // Pattern: openai-user:{userId}
  if (mainKey.startsWith('openai-user:')) {
    const userId = mainKey.slice('openai-user:'.length);
    if (userId) {
      return { keyType: 'openai-user', scopedUserId: userId };
    }
  }

  // Pattern: main (generic session)
  if (mainKey === 'main') {
    return { keyType: 'generic', scopedUserId: null };
  }

  // Everything else is legacy
  return { keyType: 'legacy', scopedUserId: null };
}

// ============================================================================
// User Identity Extraction
// ============================================================================

export interface AuthenticatedUser {
  readonly userId: string;
  readonly authMethod: 'tailscale' | 'token' | 'password' | 'anonymous';
  readonly isAdmin: boolean;
}

/**
 * Extracts user identity from the authentication result.
 * 
 * Different auth methods provide user info differently:
 * - Tailscale: User info in authResult.user
 * - Token/Password: No user info (could be treated as admin)
 * - Anonymous: No user info
 */
export function extractAuthenticatedUser(
  authResult: GatewayAuthResult | null
): AuthenticatedUser | null {
  if (!authResult?.ok) {
    return null;
  }

  // Tailscale authentication provides user information
  if (authResult.user) {
    return {
      userId: normalizeUserId(authResult.user),
      authMethod: 'tailscale',
      isAdmin: false, // Could check tailscale groups for admin status
    };
  }

  // Token-based auth - no user identity but authenticated
  // Policy decision: treat as admin or require user scoping
  if (authResult.method === 'token' || authResult.method === 'password') {
    return {
      userId: '__token_auth__',
      authMethod: authResult.method,
      isAdmin: true, // Token auth often implies admin/service access
    };
  }

  return null;
}

/**
 * Normalizes user IDs for consistent comparison.
 * Handles email addresses, usernames, etc.
 */
function normalizeUserId(userId: string): string {
  if (!userId) {
    return '';
  }
  
  // Lowercase for case-insensitive comparison
  let normalized = userId.toLowerCase().trim();
  
  // Remove common email domain suffixes if needed
  // (Customize based on your Tailscale setup)
  
  return normalized;
}

// ============================================================================
// Authorization Logic
// ============================================================================

/**
 * Main authorization function - validates session access.
 * 
 * @param authResult - The authentication result from gateway auth
 * @param requestedSessionKey - The session key from the request header (may be null)
 * @param options - Authorization options
 * @returns Authorization result with validated session key or error
 */
export function authorizeSessionAccess(
  authResult: GatewayAuthResult | null,
  requestedSessionKey: string | null | undefined,
  options: SessionAuthorizationOptions = {}
): SessionAuthorizationResult {
  const opts = { ...DEFAULT_OPTIONS, ...options };
  
  // Extract authenticated user
  const authUser = extractAuthenticatedUser(authResult);
  
  // Case 1: No session key requested - create user-scoped session
  if (!requestedSessionKey) {
    return createDefaultSession(authUser, opts);
  }

  // Case 2: Session key provided - validate access
  const parsedKey = parseSessionKey(requestedSessionKey);
  
  if (!parsedKey) {
    return {
      authorized: false,
      error: {
        code: 'INVALID_SESSION_KEY',
        message: `Invalid session key format: ${requestedSessionKey}`,
        requestedKey: requestedSessionKey,
      },
    };
  }

  return validateSessionAccess(authUser, parsedKey, opts);
}

/**
 * Creates a default user-scoped session when no key is provided.
 */
function createDefaultSession(
  authUser: AuthenticatedUser | null,
  opts: Required<SessionAuthorizationOptions>
): SessionAuthorizationResult {
  // No authenticated user - cannot create session
  if (!authUser) {
    return {
      authorized: false,
      error: {
        code: 'MISSING_USER_IDENTITY',
        message: 'Authentication required to create a session',
      },
    };
  }

  // Admin users (token auth) get a generic session if allowed
  if (authUser.isAdmin && opts.allowAdminAccess) {
    const sessionKey = `agent:${opts.defaultAgentId}:main`;
    return {
      authorized: true,
      sessionKey,
      userId: authUser.userId,
      reason: 'Admin access - generic session created',
    };
  }

  // Regular users get a user-scoped session
  const sessionKey = `agent:${opts.defaultAgentId}:user:${authUser.userId}`;
  return {
    authorized: true,
    sessionKey,
    userId: authUser.userId,
    reason: 'User-scoped session created',
  };
}

/**
 * Validates access to a specific session key.
 */
function validateSessionAccess(
  authUser: AuthenticatedUser | null,
  parsedKey: ParsedSessionKey,
  opts: Required<SessionAuthorizationOptions>
): SessionAuthorizationResult {
  
  // No authenticated user - deny access
  if (!authUser) {
    return {
      authorized: false,
      error: {
        code: 'MISSING_USER_IDENTITY',
        message: 'Authentication required to access sessions',
        requestedKey: parsedKey.raw,
      },
    };
  }

  // Admin users with allowAdminAccess can access any session
  if (authUser.isAdmin && opts.allowAdminAccess) {
    return {
      authorized: true,
      sessionKey: parsedKey.raw,
      userId: authUser.userId,
      reason: 'Admin access granted',
    };
  }

  // Handle based on session key type
  switch (parsedKey.keyType) {
    case 'user-scoped':
    case 'openai-user':
      return validateUserScopedAccess(authUser, parsedKey);
    
    case 'generic':
      return validateGenericAccess(authUser, parsedKey, opts);
    
    case 'legacy':
      return validateLegacyAccess(authUser, parsedKey, opts);
  }
}

/**
 * Validates access to user-scoped sessions.
 * Only the owning user can access their session.
 */
function validateUserScopedAccess(
  authUser: AuthenticatedUser,
  parsedKey: ParsedSessionKey
): SessionAuthorizationResult {
  const normalizedAuthUser = normalizeUserId(authUser.userId);
  const normalizedScopedUser = normalizeUserId(parsedKey.scopedUserId || '');

  if (normalizedAuthUser === normalizedScopedUser) {
    return {
      authorized: true,
      sessionKey: parsedKey.raw,
      userId: authUser.userId,
      reason: 'User owns this session',
    };
  }

  // CRITICAL: This is where we prevent the IDOR attack
  return {
    authorized: false,
    error: {
      code: 'OWNERSHIP_VIOLATION',
      message: `Access denied: Session belongs to a different user`,
      requestedKey: parsedKey.raw,
      authenticatedUser: authUser.userId,
    },
  };
}

/**
 * Validates access to generic sessions (agent:x:main).
 */
function validateGenericAccess(
  authUser: AuthenticatedUser,
  parsedKey: ParsedSessionKey,
  opts: Required<SessionAuthorizationOptions>
): SessionAuthorizationResult {
  if (opts.allowGenericSessions) {
    return {
      authorized: true,
      sessionKey: parsedKey.raw,
      userId: authUser.userId,
      reason: 'Generic session access allowed by policy',
    };
  }

  // Redirect to user-scoped session instead
  const userScopedKey = `agent:${parsedKey.agentId}:user:${authUser.userId}`;
  return {
    authorized: true,
    sessionKey: userScopedKey,
    userId: authUser.userId,
    reason: 'Redirected from generic to user-scoped session',
  };
}

/**
 * Validates access to legacy session formats.
 */
function validateLegacyAccess(
  authUser: AuthenticatedUser,
  parsedKey: ParsedSessionKey,
  opts: Required<SessionAuthorizationOptions>
): SessionAuthorizationResult {
  // Conservative approach: deny legacy formats by default
  // This forces migration to user-scoped sessions
  
  if (opts.allowGenericSessions) {
    return {
      authorized: true,
      sessionKey: parsedKey.raw,
      userId: authUser.userId,
      reason: 'Legacy session access allowed by policy',
    };
  }

  return {
    authorized: false,
    error: {
      code: 'GENERIC_SESSION_DENIED',
      message: 'Access to legacy session format denied. Use user-scoped sessions.',
      requestedKey: parsedKey.raw,
      authenticatedUser: authUser.userId,
    },
  };
}

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Generates a user-scoped session key for the given user.
 */
export function generateUserSessionKey(
  userId: string,
  agentId: string = 'main'
): string {
  const normalizedUser = normalizeUserId(userId);
  return `agent:${agentId}:user:${normalizedUser}`;
}

/**
 * Checks if a session key is user-scoped.
 */
export function isUserScopedSession(sessionKey: string): boolean {
  const parsed = parseSessionKey(sessionKey);
  return parsed?.keyType === 'user-scoped' || parsed?.keyType === 'openai-user';
}

/**
 * Extracts the user ID from a user-scoped session key.
 */
export function extractSessionUserId(sessionKey: string): string | null {
  const parsed = parseSessionKey(sessionKey);
  return parsed?.scopedUserId ?? null;
}