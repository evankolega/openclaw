// Secure command parsing and risk detection

import {
  ParsedCommand,
  CommandTier,
  ShellFeature,
  RiskIndicator,
  CommandSecurityError,
} from './command-security-types.js';

// Shell metacharacter detection patterns
const SHELL_PATTERNS: Record<ShellFeature, RegExp> = {
  [ShellFeature.PIPE]: /(?<!\\)\|(?!\|)/,
  [ShellFeature.REDIRECT_OUT]: /(?<!\\)>{1,2}/,
  [ShellFeature.REDIRECT_IN]: /(?<!\\)</,
  [ShellFeature.COMMAND_SUBSTITUTION]: /(?<!\\)\$\(|\`[^`]*\`/,
  [ShellFeature.VARIABLE_EXPANSION]: /(?<!\\)\$\{?[a-zA-Z_][a-zA-Z0-9_]*\}?/,
  [ShellFeature.BACKGROUND_EXEC]: /(?<!\\)&(?!&)\s*$/,
  [ShellFeature.COMMAND_CHAIN]: /(?<!\\)[;&]|(?<!\\)(?:\|\||&&)/,
  [ShellFeature.GLOB]: /(?<!\\)[*?]|\[.+\]/,
  [ShellFeature.SUBSHELL]: /(?<!\\)\(|\)/,
};

// High-risk pattern detection
const RISK_PATTERNS: Record<RiskIndicator, RegExp> = {
  [RiskIndicator.NETWORK_FETCH]: /\b(curl|wget|fetch)\b.*\|\s*(ba)?sh/i,
  [RiskIndicator.RECURSIVE_DELETE]: /\brm\b.*-[a-zA-Z]*r[a-zA-Z]*f|rm\b.*-[a-zA-Z]*f[a-zA-Z]*r/,
  [RiskIndicator.SYSTEM_MODIFICATION]: /\b(chmod|chown)\b.*\/(etc|usr|bin|sbin|lib|var)/,
  [RiskIndicator.ENCODED_PAYLOAD]: /base64\s+(-d|--decode)|xxd\s+-r.*\|\s*(ba)?sh/,
  [RiskIndicator.PRIVILEGE_ESCALATION]: /\b(sudo|su|doas)\b/,
  [RiskIndicator.HIDDEN_COMMAND]: /[\x00-\x08\x0b\x0c\x0e-\x1f]|[\u200b-\u200f\u2028-\u202f]/,
  [RiskIndicator.PATH_TRAVERSAL]: /\.\.\/|\.\.\\|%2e%2e/i,
  [RiskIndicator.SHELL_EXECUTION]: /\b(sh|bash|zsh|csh|tcsh|fish)\b\s+-[a-zA-Z]*c/,
};

export function parseCommand(raw: string): ParsedCommand {
  // Normalize and validate input
  const normalized = normalizeCommand(raw);
  
  // Detect shell features
  const shellFeatures = detectShellFeatures(normalized);
  
  // Detect risk indicators
  const riskIndicators = detectRiskIndicators(normalized);
  
  // Determine command tier
  const tier = determineCommandTier(shellFeatures, riskIndicators);
  
  // Parse executable and arguments
  const { executable, arguments: args } = parseExecutableAndArgs(normalized);
  
  return {
    executable,
    arguments: args,
    raw,
    tier,
    shellFeatures,
    riskIndicators,
  };
}

function normalizeCommand(raw: string): string {
  // Trim whitespace
  let normalized = raw.trim();
  
  // Check for suspiciously long commands
  if (normalized.length > 10000) {
    throw new CommandSecurityError(
      'Command exceeds maximum length',
      'COMMAND_TOO_LONG'
    );
  }
  
  // Detect and reject null bytes
  if (normalized.includes('\0')) {
    throw new CommandSecurityError(
      'Command contains null bytes',
      'NULL_BYTE_INJECTION'
    );
  }
  
  // Detect unicode homoglyphs and suspicious characters
  if (containsSuspiciousUnicode(normalized)) {
    throw new CommandSecurityError(
      'Command contains suspicious unicode characters',
      'UNICODE_SUSPICIOUS'
    );
  }
  
  return normalized;
}

function containsSuspiciousUnicode(str: string): boolean {
  // Detect confusable characters that might be used to bypass filters
  const suspiciousRanges = [
    /[\u200b-\u200f]/,  // Zero-width characters
    /[\u2028-\u202f]/,  // Line/paragraph separators
    /[\uff01-\uff5e]/,  // Fullwidth ASCII variants
    /[\u037e]/,         // Greek question mark (looks like ;)
  ];
  
  return suspiciousRanges.some(pattern => pattern.test(str));
}

function detectShellFeatures(command: string): ShellFeature[] {
  const features: ShellFeature[] = [];
  
  // Remove quoted strings to avoid false positives
  const unquoted = removeQuotedStrings(command);
  
  for (const [feature, pattern] of Object.entries(SHELL_PATTERNS)) {
    if (pattern.test(unquoted)) {
      features.push(feature as ShellFeature);
    }
  }
  
  return features;
}

function removeQuotedStrings(command: string): string {
  // Remove single-quoted strings (no escape processing)
  let result = command.replace(/'[^']*'/g, '""');
  
  // Remove double-quoted strings (respecting escapes)
  result = result.replace(/"(?:[^"\\]|\\.)*"/g, '""');
  
  return result;
}

function detectRiskIndicators(command: string): RiskIndicator[] {
  const indicators: RiskIndicator[] = [];
  
  for (const [indicator, pattern] of Object.entries(RISK_PATTERNS)) {
    if (pattern.test(command)) {
      indicators.push(indicator as RiskIndicator);
    }
  }
  
  return indicators;
}

function determineCommandTier(
  features: ShellFeature[],
  risks: RiskIndicator[]
): CommandTier {
  // Any risk indicator → HIGH_RISK
  if (risks.length > 0) {
    return CommandTier.HIGH_RISK;
  }
  
  // Shell features detected → COMPLEX
  if (features.length > 0) {
    return CommandTier.COMPLEX;
  }
  
  // No special features → SIMPLE
  return CommandTier.SIMPLE;
}

function parseExecutableAndArgs(command: string): { 
  executable: string; 
  arguments: string[] 
} {
  const tokens = tokenizeCommand(command);
  
  if (tokens.length === 0) {
    throw new CommandSecurityError('Empty command', 'EMPTY_COMMAND');
  }
  
  return {
    executable: tokens[0],
    arguments: tokens.slice(1),
  };
}

function tokenizeCommand(command: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let escaped = false;
  
  for (let i = 0; i < command.length; i++) {
    const char = command[i];
    
    if (escaped) {
      current += char;
      escaped = false;
      continue;
    }
    
    if (char === '\\' && !inSingleQuote) {
      escaped = true;
      continue;
    }
    
    if (char === "'" && !inDoubleQuote) {
      inSingleQuote = !inSingleQuote;
      continue;
    }
    
    if (char === '"' && !inSingleQuote) {
      inDoubleQuote = !inDoubleQuote;
      continue;
    }
    
    if (/\s/.test(char) && !inSingleQuote && !inDoubleQuote) {
      if (current) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    
    current += char;
  }
  
  if (current) {
    tokens.push(current);
  }
  
  if (inSingleQuote || inDoubleQuote) {
    throw new CommandSecurityError(
      'Unterminated quote in command',
      'UNTERMINATED_QUOTE'
    );
  }
  
  return tokens;
}