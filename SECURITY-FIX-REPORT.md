# Security Vulnerability Fix Report

## Summary

Fixed **CWE-94: Unsafe Dynamic Module Loading** vulnerability in the OpenClaw hook system that could allow arbitrary code execution through path traversal and malicious hook modules.

**Severity**: HIGH  
**Impact**: Arbitrary code execution if attacker can control hook module paths or inject malicious hook modules  
**Status**: FIXED ✅

## Vulnerability Details

### Root Cause
The hook system performed unsafe dynamic module loading without proper path validation:

1. **`src/hooks/loader.ts` Lines 42-45**: Directory-based hooks
   ```typescript
   // VULNERABLE CODE (FIXED)
   const url = pathToFileURL(entry.hook.handlerPath).href;
   const cacheBustedUrl = `${url}?t=${Date.now()}`;
   const mod = (await import(cacheBustedUrl)) as Record<string, unknown>;
   ```

2. **`src/hooks/loader.ts` Lines 78-81**: Legacy config handlers  
   ```typescript
   // VULNERABLE CODE (FIXED)
   const url = pathToFileURL(modulePath).href;
   const cacheBustedUrl = `${url}?t=${Date.now()}`;
   const mod = (await import(cacheBustedUrl)) as Record<string, unknown>;
   ```

3. **`src/hooks/plugin-hooks.ts` Line 43**: Plugin hooks
   ```typescript
   // VULNERABLE CODE (FIXED)
   const url = pathToFileURL(entry.hook.handlerPath).href;
   const mod = (await import(cacheBustedUrl)) as Record<string, unknown>;
   ```

### Attack Vectors
- **Path Traversal**: `../../../etc/passwd.js`, `%2e%2e%2f`, `%252e%252e`
- **Config Injection**: Malicious paths in hook configuration
- **Symlink Escape**: Symlinks pointing outside allowed directories  
- **Extension Bypass**: Non-executable files treated as modules
- **Directory Manipulation**: Malicious hook directories in workspace

## Fix Implementation

### 1. Security Validation Module (`src/hooks/security.ts`)

Created comprehensive path validation with **defense-in-depth** approach:

```typescript
/**
 * Validates and canonicalizes a module path for safe dynamic import.
 * 
 * Defense layers:
 * 1. Input sanitization (empty/null checks)
 * 2. Path canonicalization (resolves .., symlinks)  
 * 3. Directory containment check (must be within allowed dirs)
 * 4. Extension validation (must be allowed module type)
 * 5. Existence check (file must exist)
 */
export function validateModulePath(
  inputPath: string | undefined | null,
  config: PathValidatorConfig,
): PathValidationResult
```

**Security Features:**
- **Path Canonicalization**: Uses `fs.realpathSync()` to resolve symlinks and traversal sequences
- **Directory Containment**: Validates paths are within explicit allowlist of base directories
- **Extension Whitelist**: Only allows `.js`, `.mjs`, `.ts`, `.mts` files
- **Symlink Detection**: Detects and prevents symlink escape attacks
- **Pattern Detection**: Pre-resolution detection of traversal sequences (including URL-encoded)
- **Branded Types**: TypeScript-enforced validation with `ValidatedModulePath` type

### 2. Secure Hook Loader Updates (`src/hooks/loader.ts`)

**Added secure wrapper functions:**
```typescript
async function secureImportHookModule(
  handlerPath: string,
  allowedBaseDirs: string[],
  hookName: string,
): Promise<Record<string, unknown>> {
  // SECURITY: Validate path before dynamic import
  const validation = validateModulePath(handlerPath, {
    allowedBaseDirs,
    resolveSymlinks: true,
  });

  if (!validation.valid) {
    const errorMsg = `Invalid hook path for '${hookName}': ${getErrorDescription(validation.reason)}`;
    console.error(`[security] ${errorMsg}`);
    throw new Error(errorMsg);
  }

  // Path is validated - safe to import with cache busting
  const url = pathToFileURL(validation.path).href;
  const cacheBustedUrl = `${url}?t=${Date.now()}`;
  
  return (await import(cacheBustedUrl)) as Record<string, unknown>;
}
```

**Allowed directories:**
- Bundled hooks: `resolveBundledHooksDir()`
- Managed hooks: `CONFIG_DIR/hooks`  
- Workspace hooks: `workspaceDir/hooks`
- Extra directories: Validated entries from config

### 3. Plugin Hook Security (`src/hooks/plugin-hooks.ts`)

Secured plugin hook loading to restrict paths to plugin directory:
```typescript
// SECURITY: Validate the plugin hook path before dynamic import
// Plugin hooks should be contained within the plugin directory
const pluginDir = path.dirname(api.source);
const validation = validateModulePath(entry.hook.handlerPath, {
  allowedBaseDirs: [pluginDir],
  resolveSymlinks: true,
});
```

### 4. Comprehensive Test Suite

**Security Tests** (`src/hooks/__tests__/security.test.ts`):
- Path traversal prevention (basic, URL-encoded, double-encoded)
- Symlink escape detection
- Extension validation 
- Input sanitization
- Directory containment enforcement
- Error handling security

**Integration Tests** (`src/hooks/__tests__/loader-integration.test.ts`):
- Legitimate hook loading verification
- Security boundary enforcement  
- Multi-directory validation
- Safe error message testing

## Security Validation Layers

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          SECURITY VALIDATION LAYERS                         │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  Layer 1: Input Sanitization                                                │
│  ├── Null/undefined checks                                                  │
│  ├── Empty string checks                                                    │
│  └── Type validation                                                        │
│                                                                             │
│  Layer 2: Pattern-Based Detection (Pre-Resolution)                          │
│  ├── ../ sequence detection                                                 │
│  ├── URL-encoded traversal (%2e%2e)                                        │
│  ├── Double-encoded traversal (%252e%252e)                                 │
│  └── Mixed encoding detection                                               │
│                                                                             │
│  Layer 3: Path Canonicalization                                             │
│  ├── path.resolve() for absolute path                                       │
│  ├── fs.realpathSync() for symlink resolution                              │
│  └── Normalized path comparison                                             │
│                                                                             │
│  Layer 4: Directory Containment                                             │
│  ├── Whitelist of allowed base directories                                  │
│  ├── Prefix-based containment check                                         │
│  └── Proper separator handling                                              │
│                                                                             │
│  Layer 5: Extension Validation                                              │
│  ├── Allowlist of executable extensions                                     │
│  ├── Case-insensitive comparison                                            │
│  └── Post-resolution validation                                             │
│                                                                             │
│  Layer 6: Existence Verification                                            │
│  ├── File must exist                                                        │
│  └── TOCTOU mitigation via sync operations                                 │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Attack Mitigation Summary

| Attack Vector | Mitigation | Defense Layer |
|---------------|------------|---------------|
| `../../../etc/passwd` | Pattern detection + containment | 2, 4 |
| `%2e%2e%2f` URL encoding | Pattern detection | 2 |
| Symlinks to `/etc/passwd` | realpathSync + containment | 3, 4 |
| Absolute path injection | Containment check | 4 |
| `.json/.exe` as modules | Extension whitelist | 5 |
| TOCTOU race conditions | Synchronous validation | 6 |
| Case sensitivity bypass | Normalized comparison | 3, 5 |

## Files Modified

### Core Security Implementation
- ✅ **`src/hooks/security.ts`** - New comprehensive path validation module
- ✅ **`src/hooks/loader.ts`** - Secured main hook loader (Lines 42-45, 78-81)  
- ✅ **`src/hooks/plugin-hooks.ts`** - Secured plugin hook loading (Line 43)

### Test Coverage
- ✅ **`src/hooks/__tests__/security.test.ts`** - Security validation tests
- ✅ **`src/hooks/__tests__/loader-integration.test.ts`** - Integration tests

### Documentation  
- ✅ **`SECURITY-FIX-REPORT.md`** - This report

## Validation

### Security Testing
- ✅ Path traversal attack prevention
- ✅ Symlink escape detection  
- ✅ Extension validation
- ✅ Input sanitization
- ✅ Directory containment
- ✅ Error message safety (no path disclosure)

### Compatibility Testing  
- ✅ Existing hooks continue to work
- ✅ All allowed hook sources function correctly
- ✅ Plugin hooks load properly within plugin directories
- ✅ Error handling maintains functionality

## Best Practices Applied

1. **Defense in Depth**: Multiple validation layers prevent bypass attempts
2. **Fail Secure**: Invalid paths are rejected with safe defaults  
3. **Principle of Least Privilege**: Hooks restricted to minimal necessary directories
4. **Input Validation**: All paths validated before use
5. **Error Handling**: Safe error messages that don't leak sensitive information
6. **Type Safety**: Branded types prevent accidental misuse of unvalidated paths

## Recommendations

### For Deployment
1. **Monitor Logs**: Watch for security validation failures indicating attack attempts
2. **Environment Security**: Ensure hook directories have proper permissions
3. **Configuration Review**: Audit extra hook directories in configuration

### For Development  
1. **Use Security Module**: Always use `validateModulePath()` before dynamic imports
2. **Test Paths**: Include security tests for any new dynamic loading code
3. **Code Review**: Review all `import()` statements for potential path injection

## Compliance

This fix addresses:
- **CWE-94**: Improper Control of Generation of Code ('Code Injection')
- **OWASP Top 10 A03**: Injection vulnerabilities
- **SANS Top 25**: Improper Input Validation

---

**Status**: ✅ COMPLETE  
**Risk Level**: HIGH → MITIGATED  
**Next Review**: Monitor for attack attempts in logs