// Security types for command execution

export interface ParsedCommand {
  executable: string;
  arguments: string[];
  raw: string;
  tier: CommandTier;
  shellFeatures: ShellFeature[];
  riskIndicators: RiskIndicator[];
}

export enum CommandTier {
  SIMPLE = 1,      // No shell features, direct execution safe
  COMPLEX = 2,     // Contains shell features, needs approval
  HIGH_RISK = 3,   // Dangerous patterns, block or strict sandbox
}

export enum ShellFeature {
  PIPE = 'pipe',
  REDIRECT_OUT = 'redirect_out',
  REDIRECT_IN = 'redirect_in',
  COMMAND_SUBSTITUTION = 'command_substitution',
  VARIABLE_EXPANSION = 'variable_expansion',
  BACKGROUND_EXEC = 'background_exec',
  COMMAND_CHAIN = 'command_chain',
  GLOB = 'glob',
  SUBSHELL = 'subshell',
}

export enum RiskIndicator {
  NETWORK_FETCH = 'network_fetch',      // curl, wget piped to shell
  RECURSIVE_DELETE = 'recursive_delete', // rm -rf
  SYSTEM_MODIFICATION = 'system_mod',    // chmod, chown on system paths
  ENCODED_PAYLOAD = 'encoded_payload',   // base64 -d | bash
  PRIVILEGE_ESCALATION = 'priv_esc',     // sudo, su
  HIDDEN_COMMAND = 'hidden_command',     // Unusual whitespace/encoding
  PATH_TRAVERSAL = 'path_traversal',     // ../../
  SHELL_EXECUTION = 'shell_execution',   // sh, bash with -c
}

export interface CommandSecurityConfig {
  allowedExecutables?: string[];
  blockedExecutables?: string[];
  allowedShellFeatures?: ShellFeature[];
  maxCommandLength?: number;
  requireApprovalForTier2?: boolean;
  blockTier3?: boolean;
  sandboxRequired?: boolean;
}

export interface ValidationResult {
  valid: boolean;
  approved: boolean;
  requiresConfirmation: boolean;
  requiresSandbox: boolean;
  warnings: string[];
  errors: string[];
  executionMethod: 'direct' | 'shell' | 'blocked';
}

export class CommandSecurityError extends Error {
  constructor(
    message: string,
    public readonly code: string
  ) {
    super(message);
    this.name = 'CommandSecurityError';
  }
}