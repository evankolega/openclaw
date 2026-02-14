import { describe, it, expect } from 'vitest';
import {
  parseSessionKey,
  authorizeSessionAccess,
  extractAuthenticatedUser,
  generateUserSessionKey,
  isUserScopedSession,
  extractSessionUserId,
} from './session-authorization.js';
import type { GatewayAuthResult } from './auth.js';

describe('Session Authorization - CWE-639 IDOR Prevention', () => {

  // ==========================================================================
  // Session Key Parsing
  // ==========================================================================
  
  describe('parseSessionKey', () => {
    it('should parse user-scoped session keys', () => {
      const result = parseSessionKey('agent:main:user:alice');
      
      expect(result).toEqual({
        raw: 'agent:main:user:alice',
        agentId: 'main',
        mainKey: 'user:alice',
        keyType: 'user-scoped',
        scopedUserId: 'alice',
      });
    });

    it('should parse openai-user session keys', () => {
      const result = parseSessionKey('agent:workspace1:openai-user:bob@example.com');
      
      expect(result).toEqual({
        raw: 'agent:workspace1:openai-user:bob@example.com',
        agentId: 'workspace1',
        mainKey: 'openai-user:bob@example.com',
        keyType: 'openai-user',
        scopedUserId: 'bob@example.com',
      });
    });

    it('should parse generic session keys', () => {
      const result = parseSessionKey('agent:main:main');
      
      expect(result).toEqual({
        raw: 'agent:main:main',
        agentId: 'main',
        mainKey: 'main',
        keyType: 'generic',
        scopedUserId: null,
      });
    });

    it('should parse legacy session keys', () => {
      const result = parseSessionKey('agent:prod:custom-session-123');
      
      expect(result).toEqual({
        raw: 'agent:prod:custom-session-123',
        agentId: 'prod',
        mainKey: 'custom-session-123',
        keyType: 'legacy',
        scopedUserId: null,
      });
    });

    it('should return null for invalid keys', () => {
      expect(parseSessionKey('')).toBeNull();
      expect(parseSessionKey('invalid')).toBeNull();
      expect(parseSessionKey('user:alice')).toBeNull();
      expect(parseSessionKey('agent:')).toBeNull();
      expect(parseSessionKey('agent:main')).toBeNull();
    });

    it('should handle keys with extra colons in user ID', () => {
      const result = parseSessionKey('agent:main:user:alice:extra:parts');
      
      expect(result?.mainKey).toBe('user:alice:extra:parts');
      expect(result?.scopedUserId).toBe('alice:extra:parts');
    });
  });

  // ==========================================================================
  // CRITICAL: IDOR Prevention Tests
  // ==========================================================================
  
  describe('IDOR Attack Prevention', () => {
    const aliceAuth: GatewayAuthResult = {
      ok: true,
      method: 'tailscale',
      user: 'alice',
    };

    const bobAuth: GatewayAuthResult = {
      ok: true,
      method: 'tailscale', 
      user: 'bob',
    };

    it('should DENY access when user tries to access another user\'s session', () => {
      // Alice trying to access Bob's session - THIS IS THE IDOR ATTACK
      const result = authorizeSessionAccess(
        aliceAuth,
        'agent:main:user:bob'
      );

      expect(result.authorized).toBe(false);
      if (!result.authorized) {
        expect(result.error.code).toBe('OWNERSHIP_VIOLATION');
        expect(result.error.message).toContain('Access denied');
      }
    });

    it('should ALLOW access when user accesses their own session', () => {
      const result = authorizeSessionAccess(
        aliceAuth,
        'agent:main:user:alice'
      );

      expect(result.authorized).toBe(true);
      if (result.authorized) {
        expect(result.sessionKey).toBe('agent:main:user:alice');
      }
    });

    it('should handle case-insensitive user matching', () => {
      const result = authorizeSessionAccess(
        aliceAuth,
        'agent:main:user:ALICE'
      );

      expect(result.authorized).toBe(true);
    });

    it('should DENY access to openai-user sessions for different users', () => {
      const result = authorizeSessionAccess(
        aliceAuth,
        'agent:main:openai-user:bob'
      );

      expect(result.authorized).toBe(false);
      if (!result.authorized) {
        expect(result.error.code).toBe('OWNERSHIP_VIOLATION');
      }
    });

    it('should DENY access when no authentication provided', () => {
      const result = authorizeSessionAccess(
        null,
        'agent:main:user:alice'
      );

      expect(result.authorized).toBe(false);
      if (!result.authorized) {
        expect(result.error.code).toBe('MISSING_USER_IDENTITY');
      }
    });
  });

  // ==========================================================================
  // Default Session Creation
  // ==========================================================================
  
  describe('Default Session Creation', () => {
    const aliceAuth: GatewayAuthResult = {
      ok: true,
      method: 'tailscale',
      user: 'alice',
    };

    it('should create user-scoped session when no key provided', () => {
      const result = authorizeSessionAccess(aliceAuth, null);

      expect(result.authorized).toBe(true);
      if (result.authorized) {
        expect(result.sessionKey).toBe('agent:main:user:alice');
        expect(result.userId).toBe('alice');
      }
    });

    it('should create user-scoped session with custom agent ID', () => {
      const result = authorizeSessionAccess(aliceAuth, null, {
        defaultAgentId: 'workspace1',
      });

      expect(result.authorized).toBe(true);
      if (result.authorized) {
        expect(result.sessionKey).toBe('agent:workspace1:user:alice');
      }
    });

    it('should DENY session creation without authentication', () => {
      const result = authorizeSessionAccess(null, null);

      expect(result.authorized).toBe(false);
      if (!result.authorized) {
        expect(result.error.code).toBe('MISSING_USER_IDENTITY');
      }
    });
  });

  // ==========================================================================
  // Generic Sessions Policy
  // ==========================================================================
  
  describe('Generic Session Handling', () => {
    const aliceAuth: GatewayAuthResult = {
      ok: true,
      method: 'tailscale',
      user: 'alice',
    };

    it('should redirect to user-scoped session when generic session requested', () => {
      const result = authorizeSessionAccess(
        aliceAuth,
        'agent:main:main',
        { allowGenericSessions: false }
      );

      // Should redirect to user-scoped session
      expect(result.authorized).toBe(true);
      if (result.authorized) {
        expect(result.sessionKey).toBe('agent:main:user:alice');
        expect(result.reason).toContain('Redirected');
      }
    });

    it('should ALLOW generic sessions when explicitly enabled', () => {
      const result = authorizeSessionAccess(
        aliceAuth,
        'agent:main:main',
        { allowGenericSessions: true }
      );

      expect(result.authorized).toBe(true);
      if (result.authorized) {
        expect(result.sessionKey).toBe('agent:main:main');
      }
    });
  });

  // ==========================================================================
  // Admin/Token Authentication
  // ==========================================================================
  
  describe('Admin Access Policy', () => {
    const tokenAuth: GatewayAuthResult = {
      ok: true,
      method: 'token',
      user: undefined, // Token auth has no user
    };

    it('should DENY cross-user access for token auth by default', () => {
      const result = authorizeSessionAccess(
        tokenAuth,
        'agent:main:user:alice',
        { allowAdminAccess: false }
      );

      // Token auth without allowAdminAccess should fail for user sessions
      expect(result.authorized).toBe(false);
    });

    it('should ALLOW cross-user access for token auth when admin access enabled', () => {
      const result = authorizeSessionAccess(
        tokenAuth,
        'agent:main:user:alice',
        { allowAdminAccess: true }
      );

      expect(result.authorized).toBe(true);
      if (result.authorized) {
        expect(result.sessionKey).toBe('agent:main:user:alice');
        expect(result.reason).toContain('Admin access');
      }
    });

    it('should create generic session for admin when no session key provided', () => {
      const result = authorizeSessionAccess(
        tokenAuth,
        null,
        { allowAdminAccess: true }
      );

      expect(result.authorized).toBe(true);
      if (result.authorized) {
        expect(result.sessionKey).toBe('agent:main:main');
      }
    });
  });

  // ==========================================================================
  // User Identity Extraction
  // ==========================================================================
  
  describe('extractAuthenticatedUser', () => {
    it('should extract user from Tailscale auth', () => {
      const authResult: GatewayAuthResult = {
        ok: true,
        method: 'tailscale',
        user: 'alice@example.com',
      };

      const user = extractAuthenticatedUser(authResult);

      expect(user).toEqual({
        userId: 'alice@example.com',
        authMethod: 'tailscale',
        isAdmin: false,
      });
    });

    it('should mark token auth as admin', () => {
      const authResult: GatewayAuthResult = {
        ok: true,
        method: 'token',
        user: undefined,
      };

      const user = extractAuthenticatedUser(authResult);

      expect(user?.authMethod).toBe('token');
      expect(user?.isAdmin).toBe(true);
    });

    it('should return null for unauthenticated requests', () => {
      const user = extractAuthenticatedUser(null);
      expect(user).toBeNull();
    });

    it('should return null for failed authentication', () => {
      const authResult: GatewayAuthResult = {
        ok: false,
        reason: 'invalid_token',
      };

      const user = extractAuthenticatedUser(authResult);
      expect(user).toBeNull();
    });
  });

  // ==========================================================================
  // Edge Cases and Input Validation
  // ==========================================================================
  
  describe('Edge Cases', () => {
    const aliceAuth: GatewayAuthResult = {
      ok: true,
      method: 'tailscale',
      user: 'alice',
    };

    it('should handle malformed session keys', () => {
      const result = authorizeSessionAccess(
        aliceAuth,
        'invalid-session-key'
      );

      expect(result.authorized).toBe(false);
      if (!result.authorized) {
        expect(result.error.code).toBe('INVALID_SESSION_KEY');
      }
    });

    it('should handle empty session keys', () => {
      const result = authorizeSessionAccess(aliceAuth, '');

      // Empty string should be treated as no session key, create default
      expect(result.authorized).toBe(true);
      if (result.authorized) {
        expect(result.sessionKey).toBe('agent:main:user:alice');
      }
    });

    it('should handle whitespace-only session keys', () => {
      const result = authorizeSessionAccess(aliceAuth, '   ');

      // Whitespace-only should be treated as no session key
      expect(result.authorized).toBe(true);
      if (result.authorized) {
        expect(result.sessionKey).toBe('agent:main:user:alice');
      }
    });
  });

  // ==========================================================================
  // Utility Functions
  // ==========================================================================
  
  describe('Utility Functions', () => {
    it('should generate valid user session keys', () => {
      expect(generateUserSessionKey('alice')).toBe('agent:main:user:alice');
      expect(generateUserSessionKey('bob', 'workspace1')).toBe('agent:workspace1:user:bob');
    });

    it('should correctly identify user-scoped sessions', () => {
      expect(isUserScopedSession('agent:main:user:alice')).toBe(true);
      expect(isUserScopedSession('agent:main:openai-user:bob')).toBe(true);
      expect(isUserScopedSession('agent:main:main')).toBe(false);
      expect(isUserScopedSession('agent:main:legacy')).toBe(false);
    });

    it('should extract user ID from session keys', () => {
      expect(extractSessionUserId('agent:main:user:alice')).toBe('alice');
      expect(extractSessionUserId('agent:main:openai-user:bob@example.com')).toBe('bob@example.com');
      expect(extractSessionUserId('agent:main:main')).toBeNull();
      expect(extractSessionUserId('invalid')).toBeNull();
    });
  });

  // ==========================================================================
  // Integration Tests
  // ==========================================================================
  
  describe('Integration Scenarios', () => {
    it('should handle complex user IDs with special characters', () => {
      const authResult: GatewayAuthResult = {
        ok: true,
        method: 'tailscale',
        user: 'user+test@example-corp.com',
      };

      const result = authorizeSessionAccess(
        authResult,
        'agent:main:user:user+test@example-corp.com'
      );

      expect(result.authorized).toBe(true);
    });

    it('should prevent session hijacking across different agents', () => {
      const aliceAuth: GatewayAuthResult = {
        ok: true,
        method: 'tailscale',
        user: 'alice',
      };

      // Alice trying to access her session on a different agent should work
      const result1 = authorizeSessionAccess(
        aliceAuth,
        'agent:workspace1:user:alice'
      );
      expect(result1.authorized).toBe(true);

      // Alice trying to access Bob's session on any agent should fail  
      const result2 = authorizeSessionAccess(
        aliceAuth,
        'agent:workspace1:user:bob'
      );
      expect(result2.authorized).toBe(false);
    });
  });
});