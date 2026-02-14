# Hook System Security Audit Checklist

## Dynamic Code Loading Points

All dynamic imports MUST go through `validateModulePath()` validation before being passed to `import()`.

### ✅ Verified Secure Locations

| File | Line | Description | Status | Last Verified |
|------|------|-------------|--------|---------------|
| `src/hooks/loader.ts` | 163 | Directory-based hooks (new system) | ✅ SECURED | 2026-02-13 |
| `src/hooks/loader.ts` | 227 | Legacy config handlers | ✅ SECURED | 2026-02-13 |
| `src/hooks/plugin-hooks.ts` | 53 | Plugin hook loading | ✅ SECURED | 2026-02-13 |

### 🔍 Potentially Vulnerable Locations (Non-Hook)

These locations use dynamic imports but are outside the hook system scope:

| File | Line | Description | Risk Level | Notes |
|------|------|-------------|-----------|-------|
| `extensions/voice-call/src/core-bridge.ts` | 146 | Extension API loading | 🟡 MEDIUM | Uses controlled path construction with `resolveOpenClawRoot()` |
| `openclaw.mjs` | 21, 39, 50, 52 | CLI entry point | 🟢 LOW | Uses controlled resolver logic |

### 📋 Audit Process

Run this command periodically to check for new dynamic imports:

```bash
# Search for dynamic imports in the hooks directory specifically
find src/hooks -name "*.ts" -exec grep -Hn "import(" {} \;
find src/hooks -name "*.ts" -exec grep -Hn "await import" {} \;

# Search project-wide for new dynamic imports (review each one)
find src -name "*.ts" -exec grep -l "import(" {} \; | head -20
```

**Expected Results (as of 2026-02-13):**
- `src/hooks/loader.ts` - Uses `secureImportHookModule()` ✅
- `src/hooks/plugin-hooks.ts` - Uses validated path ✅  
- `src/hooks/security.ts` - Documentation only ✅

## Security Validation Requirements

### 1. Path Validation Layers

All hook paths MUST pass through these validation layers:

```typescript
// Layer 1: Input Sanitization
✅ Null/undefined/empty checks
✅ Type validation (string)

// Layer 2: Pattern Detection
✅ Basic traversal patterns (../)
✅ URL-encoded traversal (%2e%2e)
✅ Double-encoded traversal (%252e%252e)
✅ Unicode traversal variants (／, ∕, ＼)
✅ Mixed encoding attacks

// Layer 3: Path Canonicalization  
✅ Absolute path resolution (path.resolve)
✅ Symlink resolution (fs.realpathSync)
✅ TOCTOU prevention (use canonical path for import)

// Layer 4: Directory Containment
✅ Allowlist-based validation
✅ Prefix-based containment check
✅ Symlink escape detection

// Layer 5: Extension Validation
✅ Whitelist of allowed extensions (.js, .mjs, .ts, .mts)
✅ Case-insensitive comparison
✅ Post-resolution validation

// Layer 6: Existence Verification
✅ File must exist (via realpathSync)
✅ Synchronous operations (TOCTOU mitigation)
```

### 2. Allowed Directory Configuration

Current allowed base directories:

```typescript
const allowedDirs = [
  resolveBundledHooksDir(),           // Bundled with application
  path.join(CONFIG_DIR, "hooks"),     // Managed/installed hooks  
  path.join(workspaceDir, "hooks"),   // Workspace-specific hooks
  ...validatedExtraDirs               // User-configured (validated)
];
```

### 3. Attack Vector Coverage

| Attack Type | Detection Method | Test Coverage |
|-------------|------------------|---------------|
| Basic path traversal | Pattern detection | ✅ |
| URL-encoded traversal | Pattern detection | ✅ |
| Double-encoded traversal | Pattern detection | ✅ |
| Unicode normalization | Pattern detection | ✅ |
| Symlink file escape | Canonicalization + containment | ✅ |
| Symlink directory escape | Canonicalization + containment | ✅ |
| Symlink chains | Canonicalization + containment | ✅ |
| Extension bypass | Extension validation | ✅ |
| TOCTOU races | Use canonical path for import | ✅ |

## Error Handling Security

### ✅ Safe Error Practices

- Error messages do not contain sensitive paths
- Correlation IDs for debugging without information disclosure  
- Generic error codes for client consumption
- Detailed logging for internal security monitoring

### ❌ Avoid These Patterns

```typescript
// BAD: Exposes internal paths
throw new Error(`Hook not found: ${canonicalPath}`);

// BAD: Exposes allowlist configuration  
throw new Error(`Path not in: ${ALLOWED_DIRS.join(', ')}`);

// GOOD: Safe error with correlation for debugging
const correlationId = crypto.randomUUID();
logger.error('[security] Hook validation failed', { 
  correlationId, 
  reason: validation.reason,
  hookName 
});
throw new SecurityValidationError(validation.reason, inputPath);
```

## TypeScript Type Safety

### ✅ Branded Types for Compile-Time Safety

```typescript
// Only validateModulePath() can create ValidatedModulePath
type ValidatedModulePath = string & { readonly __brand: "ValidatedModulePath" };

// Prevents accidental use of unvalidated paths
async function secureImport(path: ValidatedModulePath): Promise<Module>

// Search for unsafe bypasses:
grep -rn "as ValidatedModulePath" src/hooks/
grep -rn "<ValidatedModulePath>" src/hooks/
```

**Expected Results:** Should only appear in `security.ts` validation functions.

## Monitoring and Alerting

### Security Event Logging

Monitor these log patterns for potential attacks:

```typescript
// Security validation failures (potential attacks)
"[security] Hook validation failed"
"[security] Rejected invalid extra hooks directory" 
"[security] Invalid plugin hook path"

// Error reasons to alert on:
"PATH_TRAVERSAL_DETECTED"
"SYMLINK_ESCAPE"  
"PATH_OUTSIDE_ALLOWED_DIRS"
```

### Recommended Alerting Thresholds

- **1+ PATH_TRAVERSAL_DETECTED**: Immediate alert (active attack)
- **3+ validation failures from same source**: Rate limiting + investigation
- **Any SYMLINK_ESCAPE**: High priority alert (sophisticated attack)

## Periodic Review Schedule

| Task | Frequency | Next Due | Owner |
|------|-----------|-----------|-------|
| Dynamic import audit | Monthly | 2026-03-13 | Security Team |
| Attack vector test review | Quarterly | 2026-05-13 | Dev Team |
| Allowlist directory review | Quarterly | 2026-05-13 | Dev Team |
| Penetration testing | Annually | 2027-02-13 | External |

## Threat Model

### In Scope

- **Malicious hook files**: Attacker controls hook content/location
- **Configuration injection**: Attacker influences config files
- **Path traversal**: Attacker attempts to escape allowed directories
- **Symlink attacks**: Attacker uses symlinks to escape containment
- **Plugin path manipulation**: Malicious plugins with crafted paths

### Out of Scope (Separate Security Concerns)

- **Environment variable injection**: `OPENCLAW_ROOT` manipulation
- **File system permissions**: OS-level directory access controls
- **Memory corruption**: Node.js runtime vulnerabilities  
- **Network attacks**: Remote code injection via network
- **Social engineering**: Tricking users to install malicious hooks

---

**Last Audit:** 2026-02-13  
**Next Audit Due:** 2026-03-13  
**Auditor:** Security Engineering Team