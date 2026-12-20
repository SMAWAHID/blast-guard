/**
 * Answering an agent's pre-command hook in the agent's own protocol.
 *
 * Two protocols, both read from their vendors' documentation on 2026-12-01 rather than remembered:
 *
 *   Claude Code — a PreToolUse hook (code.claude.com/docs/en/hooks). Input on stdin is JSON with
 *   `hook_event_name: "PreToolUse"`, `tool_name` and `tool_input.command`. The decision is
 *   `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny" | "ask",
 *   "permissionDecisionReason": "…"}}` on stdout with exit 0. For "deny" the reason is shown to
 *   Claude; for "ask" it is shown to the person in the permission prompt.
 *
 *   Cursor — a `beforeShellExecution` hook (.cursor/hooks.json). Input on stdin carries `command`
 *   and `cwd`; the answer is `{"permission": "allow" | "deny" | "ask", "user_message", "agent_message"}`.
 *   Cursor blocks the command when a permission hook prints invalid JSON, so it always gets an answer.
 *
 * On "allow" Claude Code gets NO output: `permissionDecision: "allow"` would skip the person's own
 * permission prompt, and a seatbelt that loosens anything has the job backwards. Silence means "no
 * opinion", and Claude Code's normal permission flow decides. Cursor has no documented way to say
 * "no opinion", so it gets "allow" — which is the guard declining to object, nothing more.
 *
 * Pure: input text in, output text and exit code out. The command module does the I/O.
 */

import { classifyCommand, SEATBELT_NOTE, type Classification } from './classify';
import type { Dialect } from './shell';

export type Protocol = 'claude' | 'cursor';

export interface HookAnswer {
  /** What to print on stdout (may be empty). */
  stdout: string;
  exitCode: number;
}

/** A hook payload bigger than this is not one an agent sent; reading stops and a person decides. */
export const MAX_HOOK_INPUT = 1_000_000;

function message(result: Classification): string {
  const parts = [`blast-guard: ${result.reason}`];
  if (result.saferAlternative) parts.push(`Instead: ${result.saferAlternative}`);
  if (result.verdict === 'deny') parts.push('If this really is what you want, a person can run it in their own terminal.');
  parts.push(SEATBELT_NOTE);
  return parts.join(' ');
}

function claudeAnswer(result: Classification): HookAnswer {
  if (result.verdict === 'allow') return { stdout: '', exitCode: 0 };
  return {
    stdout: JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: result.verdict,
        permissionDecisionReason: message(result),
      },
    }),
    exitCode: 0,
  };
}

function cursorAnswer(result: Classification): HookAnswer {
  if (result.verdict === 'allow') return { stdout: JSON.stringify({ permission: 'allow' }), exitCode: 0 };
  const text = message(result);
  return { stdout: JSON.stringify({ permission: result.verdict, user_message: text, agent_message: text }), exitCode: 0 };
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Work out the protocol from the payload when the caller did not say. The installed hooks always
 * say (`--claude`, `--cursor`); this is for someone wiring it up by hand.
 */
function detect(payload: Record<string, unknown>): Protocol | null {
  if (payload['hook_event_name'] === 'PreToolUse' || isObject(payload['tool_input'])) return 'claude';
  if (payload['hook_event_name'] === 'beforeShellExecution' || typeof payload['command'] === 'string') return 'cursor';
  return null;
}

const UNREADABLE: Classification = {
  verdict: 'ask',
  rule: 'unreadable-hook-input',
  reason: 'blast-guard could not read what the agent sent, so it cannot say whether this command is safe. A person should look.',
};

/** Answer one hook invocation. `input` is everything read from stdin. */
export function answerHook(input: string, protocol?: Protocol): HookAnswer {
  let payload: unknown;
  try {
    payload = input.length > MAX_HOOK_INPUT ? undefined : JSON.parse(input);
  } catch {
    payload = undefined;
  }

  if (!isObject(payload)) {
    // Nothing to classify. Claude Code is asked to put it to a person; Cursor is told the same,
    // because silence there would block every command.
    return (protocol ?? 'claude') === 'cursor' ? cursorAnswer(UNREADABLE) : claudeAnswer(UNREADABLE);
  }

  const kind = protocol ?? detect(payload) ?? 'claude';

  if (kind === 'claude') {
    // Only shell tools carry a command. Every other tool is none of the guard's business.
    const tool = payload['tool_name'];
    if (tool !== 'Bash' && tool !== 'PowerShell') return { stdout: '', exitCode: 0 };
    const toolInput = payload['tool_input'];
    const command = isObject(toolInput) ? toolInput['command'] : undefined;
    if (typeof command !== 'string') return claudeAnswer(UNREADABLE);
    const dialect: Dialect = tool === 'PowerShell' ? 'powershell' : 'sh';
    return claudeAnswer(classifyCommand(command, { dialect }));
  }

  const command = payload['command'];
  if (typeof command !== 'string') return cursorAnswer(UNREADABLE);
  return cursorAnswer(classifyCommand(command));
}
