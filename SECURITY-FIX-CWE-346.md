# Security Fix: CWE-346 Origin Validation Vulnerability

## Overview

This document describes the security fix for CVE-346 (Origin Validation Error) in the WebSocket gateway's origin validation system. The vulnerability allowed arbitrary loopback-to-loopback connections without proper validation.

## Vulnerability Details

### What was the problem?
The original `checkBrowserOrigin` function in `src/gateway/origin-check.ts` contained this vulnerable code:

```typescript
// VULNERABLE CODE (REMOVED)
if (isLoopbackHost(parsedOrigin.hostname) && isLoopbackHost(requestHostname)) {
  return { ok: true };  // ❌ Allows ANY loopback -> loopback connection
}
```

This allowed **any** local application to connect to **any** other local service without validation, creating several security risks:

1. **Cross-origin attacks** between local services
2. **Local privilege escalation** where malicious apps access the gateway  
3. **Browser-based attacks** from compromised localhost pages

### Attack Scenario
```
┌─────────────────┐                  ┌─────────────────┐
│ Malicious App   │   WebSocket      │ Your Gateway    │
│ localhost:8080  │ ───────────────► │ 127.0.0.1:18789 │
│ (attacker code) │     ALLOWED!     │ (sensitive API) │
└─────────────────┘                  └─────────────────┘
                    
Origin: http://localhost:8080
Host: 127.0.0.1:18789
Old code result: ✅ Both loopback → allow access
```

## The Fix

### What Changed
1. **Removed blanket loopback allowance** - No more automatic loopback-to-loopback access
2. **Require exact same-origin match** - Only identical host:port combinations allowed  
3. **Explicit allowlist required** - Cross-origin access needs explicit configuration
4. **Improved error messages** - Helpful guidance for developers

### Security Principles Applied
- **Secure by default** - Restrictive behavior unless explicitly configured
- **Principle of least privilege** - Only grant access to specifically allowed origins
- **Defense in depth** - Multiple validation layers instead of blanket exceptions

## Impact on Applications

### ✅ Still Works (No Changes Needed)
- Same-origin requests (exact host:port match)
- Explicitly configured `allowedOrigins`  
- Production deployments with proper CORS configuration

### ⚠️ Requires Configuration Update
- Development setups with frontend on different port (e.g., Vite on 5173 → gateway on 18789)
- Local testing with multiple services on different ports
- Any cross-origin loopback scenarios

## Migration Guide

### For Development Environments

**Before (worked automatically, but was vulnerable):**
```typescript
// Frontend on localhost:5173 could connect to gateway on 127.0.0.1:18789
// No configuration needed - security hole!
```

**After (secure, requires explicit configuration):**
```typescript
// config/development.ts
import { getCommonDevOrigins } from '../src/gateway/origin-check.js';

export const config = {
  gateway: {
    controlUi: {
      allowedOrigins: [
        'http://localhost:5173',  // Vite dev server
        'http://localhost:3000',  // React/Next.js dev server
        'http://127.0.0.1:8080',  // Custom local app
      ],
      
      // Or use the helper for common dev ports:
      // allowedOrigins: getCommonDevOrigins([3000, 5173, 8080])
    },
  },
};
```

### For Production Environments

**Production should already be using explicit allowedOrigins:**

```typescript
// config/production.ts
export const config = {
  gateway: {
    controlUi: {
      allowedOrigins: [
        'https://admin.mycompany.com',
        'https://dashboard.mycompany.com',
      ],
    },
  },
};
```

### Quick Development Setup

Use the provided helper function for common development scenarios:

```typescript
import { getCommonDevOrigins } from './src/gateway/origin-check.js';

// Generates origins for localhost and 127.0.0.1 on specified ports
const devOrigins = getCommonDevOrigins([3000, 5173, 8080]);
// Results in:
// [
//   'http://localhost:3000', 'http://127.0.0.1:3000',
//   'http://localhost:5173', 'http://127.0.0.1:5173', 
//   'http://localhost:8080', 'http://127.0.0.1:8080'
// ]
```

## Testing the Fix

### Vulnerability is Fixed ✅
```typescript
// This should now be REJECTED (previously allowed)
checkBrowserOrigin({
  requestHost: "127.0.0.1:18789", 
  origin: "http://localhost:5173"
})
// Result: { ok: false, reason: "origin not allowed (add to allowedOrigins)" }
```

### Legitimate Uses Still Work ✅
```typescript
// Same-origin still works
checkBrowserOrigin({
  requestHost: "localhost:18789",
  origin: "http://localhost:18789" 
})
// Result: { ok: true }

// Explicit allowlist works  
checkBrowserOrigin({
  requestHost: "127.0.0.1:18789",
  origin: "http://localhost:5173",
  allowedOrigins: ["http://localhost:5173"]
})
// Result: { ok: true }
```

## Security Verification

The fix addresses CWE-346 by ensuring:

| Aspect | Before (Vulnerable) | After (Fixed) |
|--------|-------------------|---------------|
| **Default Behavior** | Allow all loopback | Deny unless explicit |
| **Cross-port Local** | ✅ Auto-allowed | ❌ Requires configuration |
| **Same-origin** | ✅ Allowed | ✅ Still allowed |
| **Attack Surface** | Wide (any local app) | Minimal (configured only) |
| **CWE-346 Status** | **VULNERABLE** | **MITIGATED** |

## Error Messages

The fix provides helpful error messages to guide developers:

```
❌ Old: "origin not allowed" 
✅ New: "origin not allowed (for local development, add 'http://localhost:5173' to allowedOrigins configuration)"
```

## Compliance

This fix ensures compliance with:
- **CWE-346**: Origin Validation Error
- **OWASP**: Cross-Origin Resource Sharing (CORS) security
- **Security Best Practices**: Principle of least privilege, secure by default

---

## Questions?

For questions about this security fix:
1. Review the updated code in `src/gateway/origin-check.ts`
2. Check the comprehensive test cases in `src/gateway/origin-check.test.ts`  
3. Use the `getCommonDevOrigins()` helper for development configuration

**Remember**: This change makes the application more secure by default. Any inconvenience in development setup is intentional and protects against real security vulnerabilities.