// Command validation and security policy enforcement

import {
  ParsedCommand,
  CommandTier,
  ShellFeature,
  RiskIndicator,
  CommandSecurityConfig,
  ValidationResult,
  CommandSecurityError,
} from './command-security-types.js';

const DEFAULT_BLOCKED_EXECUTABLES = [
  'eval',
  'exec',
  'source',
  '.',  // source alias
];

const DANGEROUS_EXECUTABLE_PATTERNS = [
  /^\.?\//,  // Absolute or relative path execution
];

export function validateCommand(
  parsed: ParsedCommand,
  config: CommandSecurityConfig = {}
): ValidationResult {
  const result: ValidationResult = {
    valid: true,
    approved: false,
    requiresConfirmation: false,
    requiresSandbox: false,
    warnings: [],
    errors: [],
    executionMethod: 'direct',
  };
  
  // Check executable against blocklist
  const blockedExecutables = [
    ...DEFAULT_BLOCKED_EXECUTABLES,
    ...(config.blockedExecutables || []),
  ];
  
  if (blockedExecutables.includes(parsed.executable)) {
    result.valid = false;
    result.errors.push(
      `Executable '${parsed.executable}' is blocked for security reasons`
    );
    result.executionMethod = 'blocked';
    return result;
  }
  
  // Check against dangerous patterns
  for (const pattern of DANGEROUS_EXECUTABLE_PATTERNS) {
    if (pattern.test(parsed.executable)) {
      result.warnings.push(
        `Executable path '${parsed.executable}' requires additional scrutiny`
      );
      result.requiresConfirmation = true;
    }
  }
  
  // Check allowlist if provided
  if (config.allowedExecutables?.length) {
    if (!config.allowedExecutables.includes(parsed.executable)) {
      result.warnings.push(
        `Executable '${parsed.executable}' is not in the allowlist`
      );
      result.requiresConfirmation = true;
    }
  }
  
  // Process based on tier
  switch (parsed.tier) {
    case CommandTier.SIMPLE:
      result.approved = true;
      result.executionMethod = 'direct';
      break;
      
    case CommandTier.COMPLEX:
      result.executionMethod = 'shell';
      result.warnings.push(
        `Command uses shell features: ${parsed.shellFeatures.join(', ')}`
      );
      
      if (config.requireApprovalForTier2 !== false) {
        result.requiresConfirmation = true;
      }
      
      // Check if shell features are allowed
      if (config.allowedShellFeatures?.length) {
        const disallowed = parsed.shellFeatures.filter(
          f => !config.allowedShellFeatures!.includes(f)
        );
        if (disallowed.length > 0) {
          result.errors.push(
            `Disallowed shell features: ${disallowed.join(', ')}`
          );
          result.valid = false;
        }
      }
      break;
      
    case CommandTier.HIGH_RISK:
      result.executionMethod = 'shell';
      result.requiresSandbox = true;
      
      for (const indicator of parsed.riskIndicators) {
        result.warnings.push(
          `High-risk pattern detected: ${getRiskDescription(indicator)}`
        );
      }
      
      if (config.blockTier3 !== false) {
        result.valid = false;
        result.errors.push(
          'Command contains high-risk patterns and has been blocked'
        );
        result.executionMethod = 'blocked';
      } else {
        result.requiresConfirmation = true;
      }
      break;
  }
  
  // Override sandbox requirement from config
  if (config.sandboxRequired) {
    result.requiresSandbox = true;
  }
  
  return result;
}

function getRiskDescription(indicator: RiskIndicator): string {
  const descriptions: Record<RiskIndicator, string> = {
    [RiskIndicator.NETWORK_FETCH]: 
      'Network fetch piped to shell execution',
    [RiskIndicator.RECURSIVE_DELETE]: 
      'Recursive file deletion',
    [RiskIndicator.SYSTEM_MODIFICATION]: 
      'System file/permission modification',
    [RiskIndicator.ENCODED_PAYLOAD]: 
      'Possible encoded payload execution',
    [RiskIndicator.PRIVILEGE_ESCALATION]: 
      'Privilege escalation attempt',
    [RiskIndicator.HIDDEN_COMMAND]: 
      'Hidden or obfuscated command content',
    [RiskIndicator.PATH_TRAVERSAL]: 
      'Directory traversal pattern',
    [RiskIndicator.SHELL_EXECUTION]: 
      'Shell interpreter execution with command',
  };
  
  return descriptions[indicator] || indicator;
}

// Security configuration profiles for different contexts
export const SECURITY_PROFILES: Record<string, CommandSecurityConfig> = {
  // Strict mode for untrusted sources (e.g., AI-generated commands)
  strict: {
    allowedExecutables: [
      'ls', 'cat', 'head', 'tail', 'grep', 'find', 'wc',
      'echo', 'pwd', 'date', 'whoami', 'env', 'printenv',
      'node', 'npm', 'npx', 'yarn', 'pnpm',
      'python', 'python3', 'pip', 'pip3',
      'git', 'gh',
      'mkdir', 'touch', 'cp', 'mv',
    ],
    blockedExecutables: [
      'rm', 'sudo', 'su', 'chmod', 'chown', 'dd',
      'curl', 'wget', 'nc', 'netcat', 'ssh', 'scp',
      'eval', 'exec', 'source',
    ],
    allowedShellFeatures: [
      ShellFeature.GLOB,
    ],
    requireApprovalForTier2: true,
    blockTier3: true,
    sandboxRequired: false,
  },
  
  // Standard mode for interactive use
  standard: {
    blockedExecutables: ['eval', 'exec'],
    requireApprovalForTier2: true,
    blockTier3: false,
    sandboxRequired: false,
  },
  
  // Sandbox mode for high-risk operations
  sandbox: {
    requireApprovalForTier2: false,
    blockTier3: false,
    sandboxRequired: true,
  },
};