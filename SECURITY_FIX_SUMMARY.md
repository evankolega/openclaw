# Security Fix: CWE-639 Insecure Direct Object Reference in Session Management

## Summary

Fixed a critical **CWE-639 Insecure Direct Object Reference (IDOR)** vulnerability in session management that allowed authenticated users to access other users' sessions by manipulating the `x-openclaw-session-key` header.

## Vulnerability Description

### Before Fix (Vulnerable Code)
```typescript
// In src/gateway/http-utils.ts (VULNERABLE)
export function resolveSessionKey(params: {
  req: IncomingMessage;
  agentId: string;
  user?: string | undefined;
  prefix: string;
}): string {
  const explicit = getHeader(params.req, "x-openclaw-session-key")?.trim();
  if (explicit) {
    return explicit; // ❌ NO AUTHORIZATION CHECK!
  }
  // ... rest of function
}
```

### Attack Vector
1. User Alice authenticates successfully with valid credentials
2. Alice sends a request with header: `x-openclaw-session-key: agent:main:user:bob`
3. System grants Alice access to Bob's session without verifying ownership
4. Alice can read Bob's conversation history and inject commands

### Impact
- **Confidentiality**: Access to other users' conversation history and sensitive data
- **Integrity**: Ability to inject commands and modify other users' sessions  
- **Availability**: Potential for session disruption and data corruption

## Fix Implementation

### 1. Created Session Authorization Module (`src/gateway/session-authorization.ts`)

**Key Features:**
- **Session Key Parsing**: Structured parsing of session keys to understand ownership
- **User Identity Extraction**: Extract user info from different authentication methods
- **Ownership Validation**: Strict enforcement of session ownership rules
- **Policy Configuration**: Flexible options for different deployment scenarios

**Session Key Types Supported:**
- `agent:id:user:userId` - User-scoped sessions (strict ownership)
- `agent:id:openai-user:userId` - OpenAI-style user sessions (strict ownership)
- `agent:id:main` - Generic sessions (policy-controlled)
- `agent:id:legacy` - Legacy formats (policy-controlled)

### 2. Core Security Function

```typescript
/**
 * Main authorization function - validates session access.
 * This is where the IDOR attack is prevented.
 */
export function authorizeSessionAccess(
  authResult: GatewayAuthResult | null,
  requestedSessionKey: string | null | undefined,
  options: SessionAuthorizationOptions = {}
): SessionAuthorizationResult {
  // Extract user identity from auth
  const authUser = extractAuthenticatedUser(authResult);
  
  // Create user-scoped session if none requested
  if (!requestedSessionKey) {
    return createDefaultSession(authUser, opts);
  }

  // Parse and validate the requested session
  const parsedKey = parseSessionKey(requestedSessionKey);
  return validateSessionAccess(authUser, parsedKey, opts);
}
```

### 3. Critical Authorization Logic

```typescript
/**
 * Validates access to user-scoped sessions.
 * CRITICAL: This prevents the IDOR attack.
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

  // 🛡️ IDOR PREVENTION: Deny cross-user access
  return {
    authorized: false,
    error: {
      code: 'OWNERSHIP_VIOLATION',
      message: 'Access denied: Session belongs to a different user',
      requestedKey: parsedKey.raw,
      authenticatedUser: authUser.userId,
    },
  };
}
```

### 4. Updated HTTP Endpoints

**Modified Files:**
- `src/gateway/openai-http.ts` - OpenAI-compatible endpoint
- `src/gateway/openresponses-http.ts` - OpenResponses endpoint

**Integration Pattern:**
```typescript
// Secure session resolution with proper authorization
const sessionResult = resolveAuthorizedSessionKey({
  authResult,
  req,
  agentId,
  options: {
    allowAdminAccess: true,     // For backward compatibility
    allowGenericSessions: false, // Enforce user-scoped sessions
  },
});

if (!sessionResult.success) {
  return sendJson(res, sessionResult.error.status, {
    error: {
      message: sessionResult.error.message,
      type: "authorization_error",
      code: sessionResult.error.code,
    },
  });
}

// Use validated session key
const { sessionKey, userId } = sessionResult;
```

### 5. Security Audit Logging

Added comprehensive security logging:
```typescript
// Security audit logging (with masked session keys)
console.log('[SECURITY] Request processed', {
  userId: userId || 'anonymous',
  sessionKey: maskSessionKey(sessionKey), // agent:main:user:*** 
  authMethod: authResult.method,
  timestamp: new Date().toISOString(),
});
```

## Security Testing

### Test Coverage (in `src/gateway/session-authorization.test.ts`)

**IDOR Attack Prevention Tests:**
- ✅ Deny access when user tries to access another user's session
- ✅ Allow access when user accesses their own session  
- ✅ Handle case-insensitive user matching
- ✅ Deny cross-user access for different session types
- ✅ Deny access when no authentication provided

**Edge Cases:**
- ✅ Malformed session keys
- ✅ Empty/whitespace session keys
- ✅ Complex user IDs with special characters
- ✅ Session hijacking across different agents

**Policy Tests:**
- ✅ Generic session handling
- ✅ Admin access controls
- ✅ Legacy session migration

## Migration Strategy

### Phase 1: Backward Compatible Deployment
```typescript
const options = {
  allowAdminAccess: true,      // Maintain existing service access
  allowGenericSessions: true,  // Don't break existing sessions
};
```

### Phase 2: Security Hardening (Recommended)
```typescript
const options = {
  allowAdminAccess: false,     // Disable admin bypass
  allowGenericSessions: false, // Force user-scoped sessions
};
```

### Phase 3: Legacy Function Deprecation
- Remove `resolveSessionKey` legacy function
- Update all WebSocket handlers
- Complete migration to `resolveAuthorizedSessionKey`

## Error Handling

### Security-Specific HTTP Error Codes

| Scenario | HTTP Status | Error Code | Description |
|----------|-------------|------------|-------------|
| Cross-user access | 403 | `SESSION_ACCESS_DENIED` | User cannot access another user's session |
| No authentication | 401 | `AUTHENTICATION_REQUIRED` | Authentication required for session access |
| Invalid session key | 400 | `INVALID_SESSION_KEY` | Malformed session key format |
| Generic session denied | 403 | `SESSION_TYPE_NOT_ALLOWED` | Generic sessions not permitted |

## Configuration Options

### SessionAuthorizationOptions

```typescript
{
  // Allow token/password auth to access any session (admin mode)
  allowAdminAccess?: boolean;        // Default: false (secure)
  
  // Allow access to generic (non-user-scoped) sessions  
  allowGenericSessions?: boolean;    // Default: false (secure)
  
  // Default agent ID when creating new sessions
  defaultAgentId?: string;           // Default: 'main'
}
```

## Attack Prevention Summary

### Before Fix
```
Alice (authenticated) → Request with Bob's session key → ✅ Access granted (VULNERABLE)
```

### After Fix  
```
Alice (authenticated) → Request with Bob's session key → ❌ 403 Forbidden (SECURE)
Alice (authenticated) → Request with Alice's session key → ✅ Access granted (LEGITIMATE)
Alice (authenticated) → No session key → ✅ Creates Alice's session (SECURE DEFAULT)
```

## Security Benefits

1. **IDOR Prevention**: Users can only access sessions they own
2. **Defense in Depth**: Multiple validation layers
3. **Audit Trail**: Comprehensive security logging
4. **Secure Defaults**: User-scoped sessions by default
5. **Flexible Policy**: Configurable for different deployment needs
6. **Backward Compatibility**: Gradual migration support

## Files Modified

- ✅ **Created**: `src/gateway/session-authorization.ts` - Core authorization logic
- ✅ **Created**: `src/gateway/session-authorization.test.ts` - Comprehensive tests
- ✅ **Modified**: `src/gateway/http-utils.ts` - Added secure session resolution
- ✅ **Modified**: `src/gateway/openai-http.ts` - Integrated authorization
- ✅ **Modified**: `src/gateway/openresponses-http.ts` - Integrated authorization

## Compliance

- **CWE-639**: Insecure Direct Object Reference - ✅ **FIXED**
- **OWASP A01:2021**: Broken Access Control - ✅ **ADDRESSED**
- **Security Best Practices**: Authorization validation implemented

## Next Steps (Recommendations)

1. **Deploy with backward compatibility settings** initially
2. **Monitor audit logs** for session access patterns
3. **Gradually tighten security policies** as clients migrate
4. **Update WebSocket handlers** for complete coverage
5. **Consider cryptographic session keys** for additional security

This fix addresses the root cause of the IDOR vulnerability while maintaining system functionality and providing a clear migration path.