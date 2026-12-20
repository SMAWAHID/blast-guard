/**
 * Editing someone's agent settings without losing anything that was already there.
 *
 * `blast-guard install` adds one entry to a JSON file that other
 * tools, and the person, also write: Claude Code's settings.json holds their permissions and every
 * other hook; Cursor's hooks.json holds its other hooks. Replacing such a
 * file would be a quieter version of what this tool exists to prevent — something
 * helpful that overwrites what other things depended on. So:
 *
 *   - read first, and refuse to touch a file that is not valid JSON or not the shape expected,
 *     rather than "fixing" it;
 *   - change only blast-guard's own entry, found by what its command says, never by position;
 *   - copy the file as it was to `<file>.bak` before writing;
 *   - write a temporary file and rename it over the original, so a crash mid-write cannot leave
 *     half a settings file;
 *   - follow a symlink (dotfile managers link these) and write the file it points at, rather than
 *     replacing the link with a copy;
 *   - do nothing at all when the entry is already exactly right, so running it twice is safe.
 */

import { copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

/** A UTF-8 byte-order mark, built rather than typed so the source stays plain ASCII. */
const BOM = new RegExp('^' + String.fromCharCode(0xfeff));

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };

export const isJsonObject = (value: unknown): value is JsonObject => typeof value === 'object' && value !== null && !Array.isArray(value);

export interface LoadedSettings {
  /** The path actually read and written (a symlink's target). */
  path: string;
  existed: boolean;
  original: string;
  data: JsonObject;
}

export function loadSettings(path: string): LoadedSettings {
  const real = existsSync(path) ? realpathSync(path) : path;
  if (!existsSync(real)) return { path: real, existed: false, original: '', data: {} };
  const original = readFileSync(real, 'utf8');
  if (original.trim() === '') return { path: real, existed: true, original, data: {} };
  let parsed: unknown;
  try {
    // A UTF-8 byte-order mark is what Windows PowerShell's Out-File writes; JSON.parse rejects it.
    parsed = JSON.parse(original.replace(BOM, ''));
  } catch {
    throw new Error(`${real} is not valid JSON, so blast-guard will not edit it. Fix it (or move it aside) and run this again.`);
  }
  if (!isJsonObject(parsed)) throw new Error(`${real} does not hold a JSON object, so blast-guard will not edit it.`);
  return { path: real, existed: true, original, data: parsed };
}

/** Write `data` over the file, keeping the old contents in `<file>.bak`. Returns the backup's path, if one was made. */
export function saveSettings(loaded: LoadedSettings, data: JsonObject): string | null {
  const text = `${JSON.stringify(data, null, 2)}\n`;
  mkdirSync(dirname(loaded.path), { recursive: true });
  let backup: string | null = null;
  if (loaded.existed) {
    backup = `${loaded.path}.bak`;
    copyFileSync(loaded.path, backup);
  }
  const temp = `${loaded.path}.blast-guard-${process.pid}.tmp`;
  // The original's permissions carry over; a new file is readable by its owner only, since an MCP
  // config is where people sometimes put a token.
  const mode = loaded.existed ? statSync(loaded.path).mode & 0o777 : 0o600;
  writeFileSync(temp, text, { encoding: 'utf8', mode });
  renameSync(temp, loaded.path);
  return backup;
}

/** Structural equality for JSON values, so an unchanged file is never rewritten. */
export function sameJson(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * A path fit to put inside a command string in someone's settings file.
 *
 * The command line written there is run by a shell on every hook, so a path containing a quote, a
 * `$` or a backtick would be an injection into the user's own shell — from a directory name. Rather
 * than escape for two shells (sh and cmd quote differently), refuse anything outside a plain set.
 */
export function safeCommandPath(path: string): string {
  const normal = path.replace(/\\/g, '/');
  if (!/^[A-Za-z0-9 _.\-/:~()+,@]+$/.test(normal) || normal.length > 400) {
    throw new Error(`blast-guard is installed at a path it cannot safely put in a hook command (${JSON.stringify(path)}). Install it somewhere whose path has only letters, digits, spaces and . _ - / : ~ ( ) + , @.`);
  }
  return normal;
}
