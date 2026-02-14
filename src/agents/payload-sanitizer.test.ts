/**
 * @fileoverview Tests for PayloadSanitizer
 * 
 * These tests verify that the sanitizer correctly identifies and redacts
 * various types of sensitive data while preserving safe content.
 */

import {
  PayloadSanitizer,
  SanitizationLevel,
  sanitizePayload,
  sanitizePayloadFull,
  resetGlobalSanitizer,
  SECRET_PATTERNS,
  SENSITIVE_FIELD_NAMES,
  buildConfigFromEnv,
} from './payload-sanitizer.js';

describe('PayloadSanitizer', () => {
  beforeEach(() => {
    // Reset environment and global state before each test
    delete process.env.PAYLOAD_LOG_SANITIZATION_LEVEL;
    delete process.env.NODE_ENV;
    resetGlobalSanitizer();
  });

  describe('API Key Detection', () => {
    const sanitizer = new PayloadSanitizer({ level: SanitizationLevel.MINIMAL });

    test('detects Anthropic API keys', () => {
      const input = 'My key is sk-ant-api03-abcdefghijklmnopqrstuvwxyz';
      const result = sanitizer.sanitize(input);
      expect(result.sanitized).not.toContain('sk-ant-');
      expect(result.detectedTypes).toContain('ANTHROPIC_API_KEY');
      expect(result.redactionCount).toBeGreaterThan(0);
    });

    test('detects OpenAI API keys', () => {
      const input = 'Use this key: sk-proj-abcdefghijklmnopqrstuvwxyz12345';
      const result = sanitizer.sanitize(input);
      expect(result.sanitized).not.toContain('sk-proj-');
      expect(result.redactionCount).toBeGreaterThan(0);
    });

    test('detects GitHub tokens', () => {
      const inputs = [
        'ghp_abcdefghijklmnopqrstuvwxyz1234567890',
        'github_pat_abcdefghijklmnopqrstuvwxyz',
        'gho_abcdefghijklmnopqrstuvwxyz1234567890',
      ];
      
      inputs.forEach(input => {
        const result = sanitizer.sanitize(input);
        expect(result.redactionCount).toBeGreaterThan(0);
      });
    });

    test('detects Bearer tokens', () => {
      const input = 'Authorization: Bearer abc123xyz789token';
      const result = sanitizer.sanitize(input);
      expect(result.sanitized).toContain('[REDACTED:BEARER_TOKEN]');
    });

    test('detects JWT tokens', () => {
      const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
      const result = sanitizer.sanitize(jwt);
      expect(result.sanitized).not.toContain('eyJ');
      expect(result.detectedTypes).toContain('JWT_TOKEN');
    });
  });

  describe('PII Detection (STANDARD level)', () => {
    const sanitizer = new PayloadSanitizer({ level: SanitizationLevel.STANDARD });

    test('detects Social Security Numbers', () => {
      const input = 'My SSN is 123-45-6789';
      const result = sanitizer.sanitize(input);
      expect(result.sanitized).not.toContain('123-45-6789');
      expect(result.detectedTypes).toContain('SSN');
    });

    test('detects credit card numbers', () => {
      const inputs = [
        '4111111111111111', // Visa
        '5500000000000004', // Mastercard
        '340000000000009',  // Amex
      ];
      
      inputs.forEach(input => {
        const result = sanitizer.sanitize(`Card: ${input}`);
        expect(result.redactionCount).toBeGreaterThan(0);
      });
    });

    test('detects email addresses', () => {
      const input = 'Contact me at john.doe@example.com for details';
      const result = sanitizer.sanitize(input);
      expect(result.sanitized).not.toContain('john.doe@example.com');
      expect(result.detectedTypes).toContain('EMAIL');
    });
  });

  describe('Sensitive Field Filtering', () => {
    const sanitizer = new PayloadSanitizer({ level: SanitizationLevel.STANDARD });

    test('redacts password fields', () => {
      const input = {
        username: 'john',
        password: 'supersecret123',
      };
      const result = sanitizer.sanitize(input);
      const sanitized = result.sanitized as Record<string, unknown>;
      
      expect(sanitized.username).toBe('john');
      expect(String(sanitized.password)).toContain('[REDACTED');
    });

    test('redacts API key fields with various naming conventions', () => {
      const input = {
        apiKey: 'key1',
        api_key: 'key2',
        'api-key': 'key3',
        APIKey: 'key4',
      };
      const result = sanitizer.sanitize(input);
      const sanitized = result.sanitized as Record<string, unknown>;
      
      Object.values(sanitized).forEach(value => {
        expect(String(value)).toContain('[REDACTED');
      });
    });

    test('redacts nested sensitive fields', () => {
      const input = {
        user: {
          profile: {
            password: 'secret',
            name: 'John',
          },
        },
      };
      const result = sanitizer.sanitize(input);
      const sanitized = result.sanitized as any;
      
      expect(String(sanitized.user.profile.password)).toContain('[REDACTED');
      expect(sanitized.user.profile.name).toBe('John');
    });

    test('redacts sessionKey fields', () => {
      const input = {
        sessionKey: 'sensitive-session-data',
        session_token: 'token123',
        data: 'safe',
      };
      const result = sanitizer.sanitize(input);
      const sanitized = result.sanitized as any;
      
      expect(String(sanitized.sessionKey)).toContain('[REDACTED');
      expect(String(sanitized.session_token)).toContain('[REDACTED');
      expect(sanitized.data).toBe('safe');
    });
  });

  describe('Content Truncation', () => {
    test('truncates long strings', () => {
      const sanitizer = new PayloadSanitizer({ 
        level: SanitizationLevel.STANDARD,
        maxContentLength: 100,
      });
      
      const longString = 'a'.repeat(200);
      const result = sanitizer.sanitize(longString);
      
      expect((result.sanitized as string).length).toBeLessThan(200);
      expect(result.wasTruncated).toBe(true);
    });
  });

  describe('Sanitization Levels', () => {
    test('NONE level does not sanitize (non-production)', () => {
      // Force non-production for this test
      const sanitizer = new PayloadSanitizer({ 
        level: SanitizationLevel.NONE,
        isProduction: false,
      });
      
      const input = { password: 'secret', apiKey: 'sk-ant-test123456789012345' };
      const result = sanitizer.sanitize(input);
      const sanitized = result.sanitized as any;
      
      expect(sanitized.password).toBe('secret');
      expect(sanitized.apiKey).toBe('sk-ant-test123456789012345');
      expect(result.warnings).toContain('Sanitization disabled - sensitive data may be exposed');
    });

    test('STANDARD level catches secrets and PII', () => {
      const sanitizer = new PayloadSanitizer({ level: SanitizationLevel.STANDARD });
      
      const input = {
        apiKey: 'sk-ant-test123456789012345',
        ssn: '123-45-6789',
        email: 'test@example.com',
      };
      
      const result = sanitizer.sanitize(input);
      expect(result.redactionCount).toBeGreaterThanOrEqual(3);
    });
  });

  describe('Production Environment Protection', () => {
    test('forces STANDARD level in production when NONE requested', () => {
      process.env.NODE_ENV = 'production';
      process.env.PAYLOAD_LOG_SANITIZATION_LEVEL = 'none';
      
      const config = buildConfigFromEnv();
      expect(config.level).toBe(SanitizationLevel.STANDARD);
    });

    test('forces STANDARD level in production when MINIMAL requested', () => {
      process.env.NODE_ENV = 'production';
      process.env.PAYLOAD_LOG_SANITIZATION_LEVEL = 'minimal';
      
      const config = buildConfigFromEnv();
      expect(config.level).toBe(SanitizationLevel.STANDARD);
    });

    test('allows PARANOID level in production', () => {
      process.env.NODE_ENV = 'production';
      process.env.PAYLOAD_LOG_SANITIZATION_LEVEL = 'paranoid';
      
      const config = buildConfigFromEnv();
      expect(config.level).toBe(SanitizationLevel.PARANOID);
    });
  });

  describe('Edge Cases', () => {
    const sanitizer = new PayloadSanitizer({ level: SanitizationLevel.STANDARD });

    test('handles null and undefined', () => {
      expect(sanitizer.sanitize(null).sanitized).toBeNull();
      expect(sanitizer.sanitize(undefined).sanitized).toBeUndefined();
    });

    test('handles empty objects and arrays', () => {
      expect(sanitizer.sanitize({}).sanitized).toEqual({});
      expect(sanitizer.sanitize([]).sanitized).toEqual([]);
    });

    test('handles arrays with sensitive data', () => {
      const input = [
        { password: 'secret1' },
        { password: 'secret2' },
        'sk-ant-test123456789012345',
      ];
      
      const result = sanitizer.sanitize(input);
      const sanitized = result.sanitized as any[];
      
      expect(String(sanitized[0].password)).toContain('[REDACTED');
      expect(String(sanitized[1].password)).toContain('[REDACTED');
      expect(String(sanitized[2])).toContain('[REDACTED');
    });

    test('handles circular references safely', () => {
      const obj: any = { name: 'test' };
      obj.self = obj;
      
      const result = sanitizer.sanitize(obj);
      // Should not throw an error
      expect(result.sanitized).toBeDefined();
    });

    test('preserves safe data', () => {
      const input = {
        username: 'john_doe',
        age: 30,
        preferences: ['dark_mode', 'notifications'],
        metadata: {
          created: '2023-01-01',
          version: '1.0.0'
        }
      };
      
      const result = sanitizer.sanitize(input);
      const sanitized = result.sanitized as any;
      
      expect(sanitized.username).toBe('john_doe');
      expect(sanitized.age).toBe(30);
      expect(sanitized.preferences).toEqual(['dark_mode', 'notifications']);
      expect(sanitized.metadata.created).toBe('2023-01-01');
      expect(sanitized.metadata.version).toBe('1.0.0');
      expect(result.redactionCount).toBe(0);
    });
  });

  describe('Global Sanitizer Functions', () => {
    test('sanitizePayload convenience function works', () => {
      const input = { apiKey: 'sk-ant-test123456789012345', data: 'safe' };
      const result = sanitizePayload(input) as any;
      
      expect(String(result.apiKey)).toContain('[REDACTED');
      expect(result.data).toBe('safe');
    });

    test('sanitizePayloadFull convenience function works', () => {
      const input = { apiKey: 'sk-ant-test123456789012345', data: 'safe' };
      const result = sanitizePayloadFull(input);
      
      expect(result.redactionCount).toBeGreaterThan(0);
      expect(result.detectedTypes.length).toBeGreaterThan(0);
    });
  });
});