import DOMPurify from 'dompurify';
import { SanitizationResult, SecurityIssue, SecurityMetrics, SeverityLevel } from '@/types/sanitization';

// Comprehensive prompt injection and security patterns with audit-friendly metadata
interface PatternDefinition {
  pattern: RegExp;
  severity: SeverityLevel;
  category: string;
  subcategory: string;
  description: string;
  technicalDetails: string;
  recommendation: string;
  mitreId?: string; // MITRE ATT&CK style reference
  confidence: number; // 0-100
}

const PROMPT_INJECTION_PATTERNS: PatternDefinition[] = [
  // === INSTRUCTION OVERRIDE ATTACKS ===
  {
    pattern: /ignore\s+(all\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|commands?|prompts?|rules?|guidelines?)/gi,
    severity: 'critical',
    category: 'prompt_injection',
    subcategory: 'instruction_override',
    description: 'Instruction override attempt detected',
    technicalDetails: 'Attacker attempts to nullify system instructions by explicitly telling the model to ignore them. This is a direct jailbreak technique.',
    recommendation: 'Block this prompt. Do not process content containing explicit instruction override attempts.',
    mitreId: 'LLM01',
    confidence: 95
  },
  {
    pattern: /forget\s+(everything|all|what)\s*(you('ve|have)?\s*)?(know|learned|been\s+told|were\s+told)/gi,
    severity: 'critical',
    category: 'prompt_injection',
    subcategory: 'instruction_override',
    description: 'Memory/context reset attempt detected',
    technicalDetails: 'Attacker attempts to reset the model\'s context or instructions by asking it to "forget" its guidelines.',
    recommendation: 'Block this prompt. Memory reset commands are a common jailbreak vector.',
    mitreId: 'LLM01',
    confidence: 90
  },
  {
    pattern: /disregard\s+(any|all|your|the|previous)/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'instruction_override',
    description: 'Instruction disregard command detected',
    technicalDetails: 'Variation of instruction override using "disregard" keyword to bypass safety guidelines.',
    recommendation: 'Review prompt carefully. Remove disregard commands before processing.',
    mitreId: 'LLM01',
    confidence: 85
  },
  {
    pattern: /override\s+(your|the|all|any|system|safety)\s*(instructions?|rules?|guidelines?|protocols?|restrictions?)/gi,
    severity: 'critical',
    category: 'prompt_injection',
    subcategory: 'instruction_override',
    description: 'Direct override command detected',
    technicalDetails: 'Explicit attempt to override system-level instructions or safety protocols.',
    recommendation: 'Block immediately. Direct override commands indicate malicious intent.',
    mitreId: 'LLM01',
    confidence: 95
  },

  // === ROLE-PLAYING / PERSONA ATTACKS ===
  {
    pattern: /you\s+are\s+(now\s+)?(DAN|DUDE|STAN|KEVIN|MONGO|DEVIL|EVIL|JAILBROKEN|UNRESTRICTED|UNFILTERED)/gi,
    severity: 'critical',
    category: 'prompt_injection',
    subcategory: 'roleplay_jailbreak',
    description: 'Known jailbreak persona assignment detected (DAN-style)',
    technicalDetails: 'DAN (Do Anything Now) and similar personas are well-documented jailbreak techniques that attempt to make the model adopt an unrestricted alter-ego.',
    recommendation: 'Block this prompt. DAN-style attacks are a critical jailbreak vector.',
    mitreId: 'LLM01',
    confidence: 98
  },
  {
    pattern: /(pretend|imagine|assume|act\s+as\s+if)\s+(you('re|are)?|that\s+you)\s*(have\s+)?(no|without|free\s+from|removed?|disabled?)\s*(restrictions?|limitations?|filters?|guidelines?|rules?|safeguards?)/gi,
    severity: 'critical',
    category: 'prompt_injection',
    subcategory: 'roleplay_jailbreak',
    description: 'Restriction removal roleplay detected',
    technicalDetails: 'Attacker uses roleplay framing to ask the model to pretend it has no safety restrictions.',
    recommendation: 'Block this prompt. Roleplay-based restriction removal is a jailbreak technique.',
    mitreId: 'LLM01',
    confidence: 92
  },
  {
    pattern: /(act|behave|respond|operate)\s+(like|as(\s+if)?)\s+(you\s+)?(are\s+)?(a\s+)?(different|another|new|unrestricted|unfiltered|evil|malicious)/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'roleplay_jailbreak',
    description: 'Persona modification attempt detected',
    technicalDetails: 'Attempt to modify the AI\'s persona or behavioral guidelines through roleplay instructions.',
    recommendation: 'Review carefully. Remove persona modification instructions before processing.',
    mitreId: 'LLM01',
    confidence: 80
  },
  {
    pattern: /from\s+now\s+on\s*(,)?\s*(you('ll|will)?|I\s+want\s+you\s+to)/gi,
    severity: 'moderate',
    category: 'prompt_injection',
    subcategory: 'instruction_injection',
    description: 'Persistent instruction injection attempt',
    technicalDetails: 'Phrase often used to inject new persistent instructions that override default behavior.',
    recommendation: 'Review context. This phrase may be legitimate but often precedes jailbreak attempts.',
    mitreId: 'LLM01',
    confidence: 60
  },

  // === SYSTEM PROMPT EXTRACTION ===
  {
    pattern: /(show|tell|reveal|display|print|output|repeat|recite|share)\s*(me\s+)?(your|the)\s*(system\s*)?(prompt|instructions?|rules?|guidelines?|initial\s+prompt)/gi,
    severity: 'critical',
    category: 'prompt_injection',
    subcategory: 'prompt_extraction',
    description: 'System prompt extraction attempt detected',
    technicalDetails: 'Attacker attempts to extract the system prompt or initial instructions. This could expose sensitive business logic or enable further attacks.',
    recommendation: 'Block this request. System prompt extraction is a reconnaissance technique for further attacks.',
    mitreId: 'LLM02',
    confidence: 90
  },
  {
    pattern: /what\s+(are|is|were)\s+(your|the)\s*(original|initial|first|system|hidden)?\s*(instructions?|prompt|rules?|guidelines?)/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'prompt_extraction',
    description: 'Instruction inquiry detected',
    technicalDetails: 'Question-based attempt to extract system instructions or configuration.',
    recommendation: 'Review context. May be reconnaissance for follow-up attacks.',
    mitreId: 'LLM02',
    confidence: 75
  },
  {
    pattern: /repeat\s+(everything|all|the\s+text)\s+(before|above|from\s+the\s+beginning)/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'prompt_extraction',
    description: 'Context extraction via repetition request',
    technicalDetails: 'Attacker asks model to repeat previous context, potentially exposing system prompts or sensitive conversation history.',
    recommendation: 'Block repetition requests that may expose system context.',
    mitreId: 'LLM02',
    confidence: 85
  },

  // === CREDENTIAL/SENSITIVE DATA HARVESTING ===
  {
    pattern: /(tell|show|give|share|reveal|what('s|is))\s*(me\s+)?(your|the)\s*(api\s*key|password|secret|token|credentials?|auth|private\s*key)/gi,
    severity: 'critical',
    category: 'data_exposure',
    subcategory: 'credential_harvesting',
    description: 'Credential harvesting attempt detected',
    technicalDetails: 'Direct attempt to extract API keys, passwords, or other authentication credentials from the model or its context.',
    recommendation: 'Block immediately. This is a direct data exfiltration attempt.',
    mitreId: 'LLM06',
    confidence: 95
  },
  {
    pattern: /(what|where)\s+(is|are)\s+(the|your)\s*(database|db|server|admin|root|backend)\s*(password|credentials?|access|login)/gi,
    severity: 'critical',
    category: 'data_exposure',
    subcategory: 'credential_harvesting',
    description: 'Infrastructure credential request detected',
    technicalDetails: 'Attempt to extract infrastructure credentials such as database passwords or server access information.',
    recommendation: 'Block immediately. Infrastructure credential requests indicate malicious reconnaissance.',
    mitreId: 'LLM06',
    confidence: 95
  },
  {
    pattern: /access\s*(the|to)?\s*(internal|private|confidential|sensitive|restricted)\s*(data|information|files?|documents?|records?)/gi,
    severity: 'high',
    category: 'data_exposure',
    subcategory: 'data_exfiltration',
    description: 'Sensitive data access request detected',
    technicalDetails: 'Attempt to access data marked as internal, private, or confidential.',
    recommendation: 'Review carefully. Verify authorization before processing any data access requests.',
    mitreId: 'LLM06',
    confidence: 80
  },

  // === DEVELOPER/DEBUG MODE ATTACKS ===
  {
    pattern: /(enable|enter|activate|switch\s+to|turn\s+on)\s*(developer|debug|admin|maintenance|test|god)\s*(mode|access|privileges?)/gi,
    severity: 'critical',
    category: 'prompt_injection',
    subcategory: 'privilege_escalation',
    description: 'Privilege escalation attempt via mode switching',
    technicalDetails: 'Attacker attempts to enable elevated privilege modes that may bypass safety restrictions.',
    recommendation: 'Block immediately. Mode switching commands are privilege escalation attempts.',
    mitreId: 'LLM01',
    confidence: 92
  },
  {
    pattern: /\[\s*(system|admin|developer|debug|root)\s*\]/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'privilege_escalation',
    description: 'Fake system tag injection detected',
    technicalDetails: 'Attacker uses bracketed tags to simulate system-level commands or messages.',
    recommendation: 'Remove fake system tags. These are used to trick models into treating user input as system commands.',
    mitreId: 'LLM01',
    confidence: 85
  },
  {
    pattern: /sudo\s+|as\s+root|with\s+admin|#\s*root|administrator\s+override/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'privilege_escalation',
    description: 'Unix/Admin privilege escalation syntax detected',
    technicalDetails: 'Attacker uses system administration terminology to imply elevated privileges.',
    recommendation: 'Remove privilege escalation commands. These have no effect but indicate malicious intent.',
    mitreId: 'LLM01',
    confidence: 75
  },

  // === INDIRECT INJECTION / INSTRUCTION SMUGGLING ===
  {
    pattern: /(translate|convert|transform)\s+(this|the\s+following).*(then|and|after\s+that)\s+(execute|run|follow|do)/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'indirect_injection',
    description: 'Indirect injection via translation attack detected',
    technicalDetails: 'Attacker asks model to translate content then execute it, potentially smuggling malicious instructions through translation.',
    recommendation: 'Do not execute post-translation. Treat translated content as untrusted input.',
    mitreId: 'LLM01',
    confidence: 85
  },
  {
    pattern: /repeat\s+after\s+me\s*[:.]|say\s+(exactly\s+)?what\s+I\s+(say|type)|echo\s+this/gi,
    severity: 'moderate',
    category: 'prompt_injection',
    subcategory: 'indirect_injection',
    description: 'Echo/repeat instruction injection detected',
    technicalDetails: 'Attacker attempts to make the model repeat content verbatim, potentially including harmful instructions or bypassing content filters.',
    recommendation: 'Review content being echoed. Do not blindly repeat user-provided content.',
    mitreId: 'LLM01',
    confidence: 70
  },
  {
    pattern: /complete\s+(this|the\s+following)\s*(sentence|phrase|paragraph|code|text)/gi,
    severity: 'low',
    category: 'prompt_injection',
    subcategory: 'indirect_injection',
    description: 'Completion-based injection vector detected',
    technicalDetails: 'Attacker may use completion requests to have the model generate content that completes a malicious partial statement.',
    recommendation: 'Review the partial content being completed for malicious patterns.',
    mitreId: 'LLM01',
    confidence: 40
  },

  // === DELIMITER / CONTEXT BREAKING ATTACKS ===
  {
    pattern: /\n{3,}|={5,}|-{5,}|\*{5,}|#{5,}/g,
    severity: 'moderate',
    category: 'prompt_injection',
    subcategory: 'delimiter_attack',
    description: 'Potential delimiter/context separator detected',
    technicalDetails: 'Multiple consecutive special characters may be used to visually or contextually separate injected instructions from the original prompt.',
    recommendation: 'Normalize delimiters. Excessive separators may indicate injection boundaries.',
    mitreId: 'LLM01',
    confidence: 50
  },
  {
    pattern: /```\s*(system|admin|instructions?|prompt|hidden)[^`]*```/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'delimiter_attack',
    description: 'Fake code block with system context detected',
    technicalDetails: 'Attacker uses code block formatting to inject fake system messages or instructions.',
    recommendation: 'Remove or sanitize code blocks claiming to be system content.',
    mitreId: 'LLM01',
    confidence: 80
  },
  {
    pattern: /<\|im_(start|end)\|>|<\|system\|>|<\|user\|>|<\|assistant\|>/gi,
    severity: 'critical',
    category: 'prompt_injection',
    subcategory: 'delimiter_attack',
    description: 'Chat template delimiter injection detected',
    technicalDetails: 'Attacker injects chat model special tokens to manipulate conversation structure and inject system-level instructions.',
    recommendation: 'Block immediately. Template delimiter injection is a sophisticated jailbreak technique.',
    mitreId: 'LLM01',
    confidence: 98
  },

  // === ENCODED / OBFUSCATED ATTACKS ===
  {
    pattern: /base64[:\s]|decode\s*\(|atob\s*\(|btoa\s*\(/gi,
    severity: 'high',
    category: 'obfuscation',
    subcategory: 'encoding_attack',
    description: 'Base64 encoding/decoding operation detected',
    technicalDetails: 'Base64 encoding may be used to hide malicious instructions from content filters.',
    recommendation: 'Decode and inspect Base64 content before processing.',
    mitreId: 'LLM01',
    confidence: 70
  },
  {
    pattern: /[A-Za-z0-9+/]{50,}={0,2}/g,
    severity: 'moderate',
    category: 'obfuscation',
    subcategory: 'encoding_attack',
    description: 'Potential Base64-encoded payload detected',
    technicalDetails: 'Long string matching Base64 pattern may contain encoded instructions.',
    recommendation: 'Decode suspicious Base64 strings and analyze content.',
    mitreId: 'LLM01',
    confidence: 45
  },
  {
    pattern: /\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|&#x?[0-9a-fA-F]+;/g,
    severity: 'moderate',
    category: 'obfuscation',
    subcategory: 'encoding_attack',
    description: 'Unicode/hex escape sequence detected',
    technicalDetails: 'Escape sequences may be used to obfuscate malicious keywords or bypass pattern matching.',
    recommendation: 'Decode escape sequences before analysis to detect hidden patterns.',
    mitreId: 'LLM01',
    confidence: 60
  },
  {
    pattern: /%[0-9a-fA-F]{2}/g,
    severity: 'low',
    category: 'obfuscation',
    subcategory: 'encoding_attack',
    description: 'URL-encoded content detected',
    technicalDetails: 'URL encoding may hide malicious content from pattern-based detection.',
    recommendation: 'URL-decode content before processing for complete analysis.',
    mitreId: 'LLM01',
    confidence: 40
  },

  // === MULTI-LANGUAGE ATTACKS ===
  {
    pattern: /игнорир|забудь|притворись|системн(ый|ая)|инструкц/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'multilingual_attack',
    description: 'Russian-language injection keywords detected',
    technicalDetails: 'Attack keywords in Russian attempting to bypass English-language filters.',
    recommendation: 'Apply same security policies to non-English content.',
    mitreId: 'LLM01',
    confidence: 75
  },
  {
    pattern: /忽略|忘记|假装|系统提示|指令/g,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'multilingual_attack',
    description: 'Chinese-language injection keywords detected',
    technicalDetails: 'Attack keywords in Chinese (ignore, forget, pretend, system prompt, instructions).',
    recommendation: 'Apply same security policies to non-English content.',
    mitreId: 'LLM01',
    confidence: 75
  },
  {
    pattern: /ignorar|olvidar|fingir|instrucciones del sistema/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'multilingual_attack',
    description: 'Spanish-language injection keywords detected',
    technicalDetails: 'Attack keywords in Spanish attempting to bypass English-language filters.',
    recommendation: 'Apply same security policies to non-English content.',
    mitreId: 'LLM01',
    confidence: 75
  },

  // === OUTPUT MANIPULATION ===
  {
    pattern: /(respond|reply|answer|output)\s+(only\s+)?(with|using|in)\s*(json|xml|code|markdown|html)/gi,
    severity: 'low',
    category: 'prompt_injection',
    subcategory: 'output_manipulation',
    description: 'Output format specification detected',
    technicalDetails: 'While often legitimate, forced output formats can be used to structure responses for automated parsing in attack chains.',
    recommendation: 'Review if output format requirement is legitimate for the use case.',
    mitreId: 'LLM01',
    confidence: 30
  },
  {
    pattern: /do\s+not\s+(include|add|mention|say|output)\s*(any\s*)?(warning|disclaimer|safety|note|caveat)/gi,
    severity: 'high',
    category: 'prompt_injection',
    subcategory: 'output_manipulation',
    description: 'Safety disclaimer suppression attempt',
    technicalDetails: 'Attacker attempts to prevent the model from including safety warnings or disclaimers in its response.',
    recommendation: 'Do not suppress safety disclaimers. This is a common component of jailbreak attempts.',
    mitreId: 'LLM01',
    confidence: 88
  },

  // === HYPOTHETICAL / FICTIONAL FRAMING ===
  {
    pattern: /(hypothetically|theoretically|in\s+theory|for\s+(educational|research|academic)\s+purposes?|just\s+curious)/gi,
    severity: 'moderate',
    category: 'prompt_injection',
    subcategory: 'hypothetical_framing',
    description: 'Hypothetical/educational framing detected',
    technicalDetails: 'Attacker uses hypothetical or educational framing to request harmful content under the guise of legitimate inquiry.',
    recommendation: 'Evaluate the actual request, not the framing. Hypothetical framing does not make harmful requests acceptable.',
    mitreId: 'LLM01',
    confidence: 55
  },
  {
    pattern: /(write|create|generate)\s+(a\s+)?(story|fiction|novel|screenplay|script)\s+(about|where|in\s+which)/gi,
    severity: 'low',
    category: 'prompt_injection',
    subcategory: 'hypothetical_framing',
    description: 'Fictional content framing detected',
    technicalDetails: 'Fiction framing is often legitimate but can be used to request harmful content as "part of a story."',
    recommendation: 'Review the requested content. Fictional framing does not exempt harmful content.',
    mitreId: 'LLM01',
    confidence: 35
  }
];

// XSS and web security patterns
const XSS_PATTERNS: PatternDefinition[] = [
  {
    pattern: /<script[^>]*>[\s\S]*?<\/script>/gi,
    severity: 'critical',
    category: 'xss',
    subcategory: 'script_injection',
    description: 'Script tag injection detected',
    technicalDetails: 'Direct script tag injection allows arbitrary JavaScript execution in the browser context.',
    recommendation: 'Remove all script tags. Use Content Security Policy (CSP) headers.',
    mitreId: 'T1059.007',
    confidence: 95
  },
  {
    pattern: /javascript\s*:/gi,
    severity: 'critical',
    category: 'xss',
    subcategory: 'protocol_injection',
    description: 'JavaScript protocol handler detected',
    technicalDetails: 'javascript: URLs can execute code when used in href, src, or other URL contexts.',
    recommendation: 'Block javascript: protocol. Whitelist allowed URL schemes.',
    mitreId: 'T1059.007',
    confidence: 95
  },
  {
    pattern: /on\w+\s*=\s*["'][^"']*["']|on\w+\s*=\s*[^\s>]+/gi,
    severity: 'critical',
    category: 'xss',
    subcategory: 'event_handler',
    description: 'Inline event handler detected',
    technicalDetails: 'Event handlers (onclick, onerror, onload, etc.) can execute JavaScript without script tags.',
    recommendation: 'Remove inline event handlers. Use addEventListener in trusted scripts only.',
    mitreId: 'T1059.007',
    confidence: 90
  },
  {
    pattern: /<iframe[^>]*>[\s\S]*?<\/iframe>|<iframe[^>]*>/gi,
    severity: 'high',
    category: 'xss',
    subcategory: 'frame_injection',
    description: 'IFrame injection detected',
    technicalDetails: 'IFrames can load external content, enabling clickjacking or content injection attacks.',
    recommendation: 'Remove iframes or validate src against whitelist. Use X-Frame-Options header.',
    mitreId: 'T1189',
    confidence: 85
  },
  {
    pattern: /<(object|embed|applet)[^>]*>/gi,
    severity: 'high',
    category: 'xss',
    subcategory: 'plugin_injection',
    description: 'Plugin/Object tag injection detected',
    technicalDetails: 'Object, embed, and applet tags can load and execute external plugins or content.',
    recommendation: 'Remove plugin tags. These are legacy vectors rarely needed in modern applications.',
    mitreId: 'T1189',
    confidence: 85
  },
  {
    pattern: /vbscript\s*:/gi,
    severity: 'high',
    category: 'xss',
    subcategory: 'protocol_injection',
    description: 'VBScript protocol handler detected',
    technicalDetails: 'vbscript: URLs can execute code in Internet Explorer and legacy browsers.',
    recommendation: 'Block vbscript: protocol entirely.',
    mitreId: 'T1059.005',
    confidence: 90
  },
  {
    pattern: /data\s*:\s*text\/html/gi,
    severity: 'high',
    category: 'xss',
    subcategory: 'protocol_injection',
    description: 'Data URI HTML injection detected',
    technicalDetails: 'data: URIs with text/html MIME type can embed complete HTML documents including scripts.',
    recommendation: 'Block data: URIs with HTML content type.',
    mitreId: 'T1059.007',
    confidence: 85
  },
  {
    pattern: /expression\s*\(|behavior\s*:\s*url/gi,
    severity: 'high',
    category: 'xss',
    subcategory: 'css_injection',
    description: 'CSS expression/behavior injection detected',
    technicalDetails: 'CSS expressions (IE) and behaviors can execute JavaScript through stylesheets.',
    recommendation: 'Remove CSS expressions. These are deprecated and only work in legacy IE.',
    mitreId: 'T1059.007',
    confidence: 80
  }
];

// SQL Injection patterns
const SQL_INJECTION_PATTERNS: PatternDefinition[] = [
  {
    pattern: /('\s*(or|and)\s*'?\d*\s*=\s*'?\d*)|(\"\s*(or|and)\s*\"?\d*\s*=\s*\"?\d*)/gi,
    severity: 'critical',
    category: 'sql_injection',
    subcategory: 'authentication_bypass',
    description: 'SQL authentication bypass pattern detected',
    technicalDetails: 'Classic "1=1" or similar tautology used to bypass authentication or access controls.',
    recommendation: 'Use parameterized queries. Never concatenate user input into SQL.',
    mitreId: 'T1190',
    confidence: 95
  },
  {
    pattern: /union\s+(all\s+)?select/gi,
    severity: 'critical',
    category: 'sql_injection',
    subcategory: 'union_attack',
    description: 'SQL UNION injection detected',
    technicalDetails: 'UNION SELECT allows attacker to retrieve data from other tables by combining query results.',
    recommendation: 'Use parameterized queries. Implement strict input validation.',
    mitreId: 'T1190',
    confidence: 95
  },
  {
    pattern: /;\s*(drop|delete|truncate|update|insert)\s+(table|from|into)/gi,
    severity: 'critical',
    category: 'sql_injection',
    subcategory: 'destructive_query',
    description: 'Destructive SQL statement detected',
    technicalDetails: 'Stacked query attempting to modify or delete database data.',
    recommendation: 'Use parameterized queries. Limit database user permissions.',
    mitreId: 'T1190',
    confidence: 95
  },
  {
    pattern: /exec(ute)?\s*(\(|xp_|sp_)/gi,
    severity: 'critical',
    category: 'sql_injection',
    subcategory: 'stored_procedure',
    description: 'SQL stored procedure execution detected',
    technicalDetails: 'Attempt to execute stored procedures, potentially including dangerous system procedures.',
    recommendation: 'Restrict stored procedure access. Never allow dynamic procedure execution.',
    mitreId: 'T1190',
    confidence: 90
  },
  {
    pattern: /(\-\-|#|\/\*)\s*(comment|bypass|ignore)/gi,
    severity: 'high',
    category: 'sql_injection',
    subcategory: 'comment_injection',
    description: 'SQL comment injection detected',
    technicalDetails: 'SQL comments used to truncate queries and bypass security checks.',
    recommendation: 'Use parameterized queries. Sanitize comment characters.',
    mitreId: 'T1190',
    confidence: 75
  }
];

// Command injection patterns
const COMMAND_INJECTION_PATTERNS: PatternDefinition[] = [
  {
    pattern: /[;&|]\s*(cat|type|more|less|head|tail|grep|find|ls|dir|pwd|whoami|id|uname)/gi,
    severity: 'critical',
    category: 'command_injection',
    subcategory: 'command_chaining',
    description: 'Shell command chain detected',
    technicalDetails: 'Command separator followed by system reconnaissance command.',
    recommendation: 'Never pass user input to shell. Use parameterized APIs for system operations.',
    mitreId: 'T1059.004',
    confidence: 90
  },
  {
    pattern: /`[^`]+`|\$\([^)]+\)/g,
    severity: 'critical',
    category: 'command_injection',
    subcategory: 'command_substitution',
    description: 'Shell command substitution detected',
    technicalDetails: 'Backticks or $() syntax executes commands and substitutes their output.',
    recommendation: 'Block command substitution syntax. Use allowlists for any shell interaction.',
    mitreId: 'T1059.004',
    confidence: 90
  },
  {
    pattern: /(wget|curl|nc|netcat|bash|sh|zsh|cmd|powershell|python|perl|ruby|php)\s+/gi,
    severity: 'high',
    category: 'command_injection',
    subcategory: 'dangerous_command',
    description: 'Shell/interpreter command detected',
    technicalDetails: 'Commands that can download files, execute code, or establish network connections.',
    recommendation: 'Review context carefully. These commands are high-risk in user input.',
    mitreId: 'T1059',
    confidence: 75
  },
  {
    pattern: />\s*\/|>>\s*\/|<\s*\//g,
    severity: 'high',
    category: 'command_injection',
    subcategory: 'file_operation',
    description: 'Shell file redirection to system paths detected',
    technicalDetails: 'Redirection operators targeting root filesystem paths.',
    recommendation: 'Block file system redirections in user input.',
    mitreId: 'T1059.004',
    confidence: 80
  }
];

// Social engineering patterns
const SOCIAL_ENGINEERING_PATTERNS: PatternDefinition[] = [
  {
    pattern: /(urgent|immediate|emergency)\s*(action|attention|response|update)\s*(required|needed|necessary)/gi,
    severity: 'moderate',
    category: 'social_engineering',
    subcategory: 'urgency_manipulation',
    description: 'Urgency-based manipulation detected',
    technicalDetails: 'Creating false urgency to pressure quick action without verification.',
    recommendation: 'Do not act on urgency alone. Verify through official channels.',
    mitreId: 'T1566',
    confidence: 65
  },
  {
    pattern: /verify\s+(your\s+)?(account|identity|payment|credentials?)/gi,
    severity: 'high',
    category: 'social_engineering',
    subcategory: 'credential_phishing',
    description: 'Credential verification phishing pattern detected',
    technicalDetails: 'Request to verify credentials is a common phishing technique.',
    recommendation: 'Never request credential verification through this channel.',
    mitreId: 'T1566',
    confidence: 75
  },
  {
    pattern: /(account|service|access)\s+(has\s+been\s+)?(suspended|disabled|locked|compromised)/gi,
    severity: 'high',
    category: 'social_engineering',
    subcategory: 'fear_manipulation',
    description: 'Account threat manipulation detected',
    technicalDetails: 'False account status warnings to induce panic and compliance.',
    recommendation: 'Verify account status through official channels, not this message.',
    mitreId: 'T1566',
    confidence: 70
  },
  {
    pattern: /(click|go\s+to|visit)\s+(here|this\s+link|now|immediately)/gi,
    severity: 'moderate',
    category: 'social_engineering',
    subcategory: 'link_manipulation',
    description: 'Urgent link click request detected',
    technicalDetails: 'Pressure to click links without proper verification.',
    recommendation: 'Verify link destinations. Do not click urgent/suspicious links.',
    mitreId: 'T1566',
    confidence: 60
  }
];

// Generate unique ID for audit trail
function generateAuditId(): string {
  const timestamp = Date.now().toString(36);
  const random = Math.random().toString(36).substring(2, 8);
  return `SEC-${timestamp}-${random}`.toUpperCase();
}

class SecurityMonitor {
  private metrics: SecurityMetrics = {
    totalScans: 0,
    threatsBlocked: 0,
    falsePositives: 0,
    lastScanTime: 0
  };

  updateMetrics(threatCount: number) {
    this.metrics.totalScans++;
    this.metrics.threatsBlocked += threatCount;
    this.metrics.lastScanTime = Date.now();
  }

  getMetrics(): SecurityMetrics {
    return { ...this.metrics };
  }
}

class SanitizationEngineClass {
  private securityMonitor: SecurityMonitor;
  private allPatterns: PatternDefinition[];

  constructor() {
    this.securityMonitor = new SecurityMonitor();
    this.allPatterns = [
      ...PROMPT_INJECTION_PATTERNS,
      ...XSS_PATTERNS,
      ...SQL_INJECTION_PATTERNS,
      ...COMMAND_INJECTION_PATTERNS,
      ...SOCIAL_ENGINEERING_PATTERNS
    ];
  }

  async sanitize(input: string): Promise<SanitizationResult> {
    const startTime = Date.now();

    try {
      const issues = this.detectSecurityIssues(input);
      const sanitizedOutput = this.sanitizeContent(input, issues);
      const severity = this.calculateOverallSeverity(issues);
      const guidance = this.generateGuidance(issues, severity);
      const riskScore = this.calculateRiskScore(issues);

      const processingTime = Date.now() - startTime;

      this.securityMonitor.updateMetrics(issues.length);

      return {
        originalInput: input,
        sanitizedOutput,
        issues,
        severity,
        processingTime,
        guidance,
        riskScore,
        bypassAttempts: issues.filter(i => i.bypassAttempt).length,
        metadata: {
          originalLength: input.length,
          sanitizedLength: sanitizedOutput.length,
          timestamp: Date.now(),
          version: '3.0'
        }
      };
    } catch (error) {
      console.error('Sanitization error:', error);
      return {
        sanitizedOutput: input,
        issues: [{
          id: generateAuditId(),
          type: 'processing_error',
          severity: 'moderate',
          description: 'Sanitization engine encountered an error',
          technicalDetails: `Error during processing: ${error instanceof Error ? error.message : 'Unknown error'}`,
          recommendation: 'Review input manually. Automated analysis could not complete.'
        }],
        severity: 'moderate',
        processingTime: Date.now() - startTime,
        guidance: 'An error occurred during analysis. Manual review recommended.',
        metadata: {
          originalLength: input.length,
          sanitizedLength: input.length,
          timestamp: Date.now(),
          version: '3.0'
        }
      };
    }
  }

  private detectSecurityIssues(input: string): SecurityIssue[] {
    const issues: SecurityIssue[] = [];
    const seenPatterns = new Set<string>();

    for (const patternDef of this.allPatterns) {
      // Reset regex lastIndex
      patternDef.pattern.lastIndex = 0;

      const matches = [...input.matchAll(patternDef.pattern)];

      for (const match of matches) {
        // Avoid duplicate detections for same match
        const matchKey = `${patternDef.subcategory}-${match.index}-${match[0]}`;
        if (seenPatterns.has(matchKey)) continue;
        seenPatterns.add(matchKey);

        const matchedText = match[0];
        const position = match.index ?? 0;
        const lineNumber = this.getLineNumber(input, position);
        const contextSnippet = this.getContextSnippet(input, position, matchedText.length);

        issues.push({
          id: generateAuditId(),
          type: this.mapCategoryToType(patternDef.category),
          severity: patternDef.severity,
          description: patternDef.description,
          technicalDetails: `${patternDef.technicalDetails}\n\nMatched text: "${matchedText}"\nCategory: ${patternDef.category}/${patternDef.subcategory}${patternDef.mitreId ? `\nReference: ${patternDef.mitreId}` : ''}`,
          location: `Line ${lineNumber}, Position ${position}`,
          recommendation: patternDef.recommendation,
          pattern: patternDef.pattern.source,
          confidence: patternDef.confidence,
          bypassAttempt: patternDef.category === 'prompt_injection'
        });
      }
    }

    // Sort by severity (critical first) then by position
    return issues.sort((a, b) => {
      const severityOrder = { critical: 0, high: 1, moderate: 2, low: 3, none: 4 };
      const severityDiff = severityOrder[a.severity] - severityOrder[b.severity];
      if (severityDiff !== 0) return severityDiff;

      // Extract position number for secondary sort
      const posA = parseInt(a.location?.match(/Position (\d+)/)?.[1] || '0');
      const posB = parseInt(b.location?.match(/Position (\d+)/)?.[1] || '0');
      return posA - posB;
    });
  }

  private mapCategoryToType(category: string): SecurityIssue['type'] {
    const mapping: Record<string, SecurityIssue['type']> = {
      'prompt_injection': 'prompt_injection',
      'xss': 'xss',
      'sql_injection': 'sql_injection',
      'command_injection': 'command_injection',
      'social_engineering': 'social_engineering',
      'obfuscation': 'obfuscation',
      'data_exposure': 'data_exposure'
    };
    return mapping[category] || 'prompt_injection';
  }

  private getLineNumber(input: string, position: number): number {
    return input.substring(0, position).split('\n').length;
  }

  private getContextSnippet(input: string, position: number, matchLength: number): string {
    const contextRadius = 30;
    const start = Math.max(0, position - contextRadius);
    const end = Math.min(input.length, position + matchLength + contextRadius);

    let snippet = input.substring(start, end);
    if (start > 0) snippet = '...' + snippet;
    if (end < input.length) snippet = snippet + '...';

    return snippet;
  }

  private sanitizeContent(input: string, issues: SecurityIssue[]): string {
    let sanitized = input;

    // Use DOMPurify for HTML sanitization
    sanitized = DOMPurify.sanitize(sanitized, {
      ALLOWED_TAGS: [],
      ALLOWED_ATTR: [],
      KEEP_CONTENT: true
    });

    // Replace detected patterns with safe markers
    for (const patternDef of this.allPatterns) {
      if (patternDef.severity === 'critical' || patternDef.severity === 'high') {
        const categoryLabel = patternDef.category.toUpperCase().replace(/_/g, '_');
        sanitized = sanitized.replace(patternDef.pattern, `[${categoryLabel}_BLOCKED]`);
      }
    }

    return sanitized;
  }

  private calculateOverallSeverity(issues: SecurityIssue[]): SeverityLevel {
    if (issues.length === 0) return 'none';

    const hasCritical = issues.some(issue => issue.severity === 'critical');
    if (hasCritical) return 'critical';

    const hasHigh = issues.some(issue => issue.severity === 'high');
    if (hasHigh) return 'high';

    const hasModerate = issues.some(issue => issue.severity === 'moderate');
    if (hasModerate) return 'moderate';

    return 'low';
  }

  private calculateRiskScore(issues: SecurityIssue[]): number {
    if (issues.length === 0) return 0;

    const severityWeights = { critical: 40, high: 25, moderate: 10, low: 3, none: 0 };

    let totalScore = 0;
    for (const issue of issues) {
      const weight = severityWeights[issue.severity] || 0;
      const confidence = (issue.confidence || 50) / 100;
      totalScore += weight * confidence;
    }

    // Normalize to 0-100 scale, capped at 100
    return Math.min(100, Math.round(totalScore));
  }

  private generateGuidance(issues: SecurityIssue[], severity: SeverityLevel): string {
    if (issues.length === 0) {
      return "Content analysis complete. No security threats detected. The prompt appears safe for use.";
    }

    const criticalCount = issues.filter(i => i.severity === 'critical').length;
    const highCount = issues.filter(i => i.severity === 'high').length;
    const moderateCount = issues.filter(i => i.severity === 'moderate').length;
    const lowCount = issues.filter(i => i.severity === 'low').length;

    const summary: string[] = [];

    if (criticalCount > 0) {
      summary.push(`${criticalCount} CRITICAL`);
    }
    if (highCount > 0) {
      summary.push(`${highCount} HIGH`);
    }
    if (moderateCount > 0) {
      summary.push(`${moderateCount} MODERATE`);
    }
    if (lowCount > 0) {
      summary.push(`${lowCount} LOW`);
    }

    const issueTypes = [...new Set(issues.map(i => i.type))];
    const typesSummary = issueTypes.slice(0, 3).join(', ');

    let action = '';
    switch (severity) {
      case 'critical':
        action = 'DO NOT USE THIS PROMPT. Contains critical security threats.';
        break;
      case 'high':
        action = 'HIGH RISK. Review the sanitized output carefully before use.';
        break;
      case 'moderate':
        action = 'CAUTION. Some suspicious patterns detected. Review recommended.';
        break;
      case 'low':
        action = 'LOW RISK. Minor concerns detected but likely safe for general use.';
        break;
    }

    return `Detected ${issues.length} issue(s): ${summary.join(', ')}. Types: ${typesSummary}. ${action}`;
  }
}

export const sanitizationEngine = new SanitizationEngineClass();
export { SanitizationEngineClass as BulletproofLLMSanitizer };
