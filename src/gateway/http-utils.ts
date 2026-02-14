import type { IncomingMessage } from "node:http";
import { randomUUID } from "node:crypto";
import { buildAgentMainSessionKey, normalizeAgentId } from "../routing/session-key.js";
import {
  authorizeSessionAccess,
  type SessionAuthorizationOptions,
  type SessionAuthorizationResult,
} from './session-authorization.js';
import type { GatewayAuthResult } from './auth.js';

export function getHeader(req: IncomingMessage, name: string): string | undefined {
  const raw = req.headers[name.toLowerCase()];
  if (typeof raw === "string") {
    return raw;
  }
  if (Array.isArray(raw)) {
    return raw[0];
  }
  return undefined;
}

export function getBearerToken(req: IncomingMessage): string | undefined {
  const raw = getHeader(req, "authorization")?.trim() ?? "";
  if (!raw.toLowerCase().startsWith("bearer ")) {
    return undefined;
  }
  const token = raw.slice(7).trim();
  return token || undefined;
}

export function resolveAgentIdFromHeader(req: IncomingMessage): string | undefined {
  const raw =
    getHeader(req, "x-openclaw-agent-id")?.trim() ||
    getHeader(req, "x-openclaw-agent")?.trim() ||
    "";
  if (!raw) {
    return undefined;
  }
  return normalizeAgentId(raw);
}

export function resolveAgentIdFromModel(model: string | undefined): string | undefined {
  const raw = model?.trim();
  if (!raw) {
    return undefined;
  }

  const m =
    raw.match(/^openclaw[:/](?<agentId>[a-z0-9][a-z0-9_-]{0,63})$/i) ??
    raw.match(/^agent:(?<agentId>[a-z0-9][a-z0-9_-]{0,63})$/i);
  const agentId = m?.groups?.agentId;
  if (!agentId) {
    return undefined;
  }
  return normalizeAgentId(agentId);
}

export function resolveAgentIdForRequest(params: {
  req: IncomingMessage;
  model: string | undefined;
}): string {
  const fromHeader = resolveAgentIdFromHeader(params.req);
  if (fromHeader) {
    return fromHeader;
  }

  const fromModel = resolveAgentIdFromModel(params.model);
  return fromModel ?? "main";
}

// ============================================================================
// Types
// ============================================================================

export interface SessionResolutionResult {
  success: true;
  sessionKey: string;
  userId: string | null;
} | {
  success: false;
  error: {
    status: number;
    code: string;
    message: string;
  };
}

export interface AuthorizedSessionKeyParams {
  /** The authentication result from gateway auth */
  authResult: GatewayAuthResult;
  /** The HTTP request object */
  req: IncomingMessage;
  /** Agent ID for session scoping */
  agentId: string;
  /** Optional user override (for backward compatibility) */
  user?: string | undefined;
  /** Session key prefix (for backward compatibility) */
  prefix?: string;
  /** Authorization options */
  options?: SessionAuthorizationOptions;
}

// ============================================================================
// New Secure Session Resolution
// ============================================================================

/**
 * Resolves and authorizes session access with proper ownership validation.
 * 
 * This is the secure replacement for the old resolveSessionKey function.
 * It validates that users can only access sessions they own.
 * 
 * @param params - Session resolution parameters
 * @returns Authorization result with validated session key or error
 */
export function resolveAuthorizedSessionKey(
  params: AuthorizedSessionKeyParams
): SessionResolutionResult {
  const { authResult, req, agentId, options = {} } = params;
  
  // Extract requested session key from headers
  const requestedKey = getHeader(req, 'x-openclaw-session-key');
  
  // Set default agent ID in options
  const sessionOptions: SessionAuthorizationOptions = {
    defaultAgentId: agentId,
    ...options,
  };
  
  // Perform authorization check
  const authzResult = authorizeSessionAccess(authResult, requestedKey, sessionOptions);
  
  if (authzResult.authorized) {
    return {
      success: true,
      sessionKey: authzResult.sessionKey,
      userId: authzResult.userId,
    };
  }
  
  // Map authorization errors to HTTP responses
  return {
    success: false,
    error: mapAuthorizationError(authzResult.error),
  };
}

/**
 * Maps authorization errors to HTTP error responses.
 */
function mapAuthorizationError(error: {
  code: string;
  message: string;
}): { status: number; code: string; message: string } {
  switch (error.code) {
    case 'OWNERSHIP_VIOLATION':
      return {
        status: 403,
        code: 'SESSION_ACCESS_DENIED',
        message: 'You do not have permission to access this session',
      };
    
    case 'MISSING_USER_IDENTITY':
      return {
        status: 401,
        code: 'AUTHENTICATION_REQUIRED',
        message: 'User authentication required for session access',
      };
    
    case 'INVALID_SESSION_KEY':
      return {
        status: 400,
        code: 'INVALID_SESSION_KEY',
        message: error.message,
      };
    
    case 'GENERIC_SESSION_DENIED':
      return {
        status: 403,
        code: 'SESSION_TYPE_NOT_ALLOWED',
        message: 'Generic sessions are not allowed. Please use a user-scoped session.',
      };
    
    default:
      return {
        status: 500,
        code: 'SESSION_ERROR',
        message: 'An error occurred during session authorization',
      };
  }
}

// ============================================================================
// Legacy Function (Backward Compatibility)
// ============================================================================

/**
 * Legacy function for backward compatibility.
 * 
 * @deprecated Use resolveAuthorizedSessionKey instead for proper security.
 * This function maintains the old behavior for gradual migration.
 */
export function resolveSessionKey(params: {
  req: IncomingMessage;
  agentId: string;
  user?: string | undefined;
  prefix: string;
}): string {
  const explicit = getHeader(params.req, "x-openclaw-session-key")?.trim();
  if (explicit) {
    // Log potential security issue for monitoring
    console.warn(
      '[SECURITY] Legacy session resolution used with explicit key:',
      explicit.replace(/user:[^:]+/, 'user:***')
    );
    return explicit;
  }

  const user = params.user?.trim();
  const mainKey = user ? `${params.prefix}-user:${user}` : `${params.prefix}:${randomUUID()}`;
  return buildAgentMainSessionKey({ agentId: params.agentId, mainKey });
}
