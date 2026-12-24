import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export function stateDir(): string {
  const dir = process.env.CURBROUNDS_STATE_DIR || join(homedir(), ".curbrounds");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

/** Per-install secret used to derive ownership tokens. Created once, readable only by this user. */
export function installSecret(dir: string): Buffer {
  const file = join(dir, "secret");
  try {
    writeFileSync(file, randomBytes(32), { flag: "wx", mode: 0o600 });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
  }
  return readFileSync(file);
}
