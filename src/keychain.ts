import { execFileSync } from 'node:child_process';

/**
 * Secret storage backed by the macOS Keychain, used instead of writing tokens
 * in cleartext next to the build output. Falls back to the caller's file
 * handling on any non-macOS host (see utils.ts).
 */

const SERVICE = 'spotify-mcp';

/** Exit code `security` uses for "the item is not in the keychain". */
const ERR_ITEM_NOT_FOUND = 44;

export type SecretAccount = 'clientSecret' | 'accessToken' | 'refreshToken';

export function isKeychainAvailable(): boolean {
  if (process.platform !== 'darwin') {
    return false;
  }

  try {
    execFileSync('security', ['-h'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

export function readSecret(account: SecretAccount): string | undefined {
  try {
    const value = execFileSync(
      'security',
      ['find-generic-password', '-s', SERVICE, '-a', account, '-w'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
    );
    // `security -w` terminates the secret with a single newline of its own.
    return value.replace(/\n$/, '');
  } catch (error) {
    if (isItemNotFound(error)) {
      return undefined;
    }
    throw new Error(
      `Failed to read ${account} from the keychain: ${describe(error)}`,
    );
  }
}

export function writeSecret(account: SecretAccount, value: string): void {
  // `-w` with no inline value makes `security` prompt on /dev/tty, which
  // ignores piped stdin and survives redirected stderr, so the CLI just hangs.
  // `-X` takes the secret as hex instead, which sidesteps the prompt and any
  // quoting hazards, and running it through `security -i` sends the command
  // over stdin so the secret never lands in argv where `ps` would expose it.
  const hex = Buffer.from(value, 'utf8').toString('hex');

  try {
    execFileSync('security', ['-i'], {
      input: `add-generic-password -U -s ${SERVICE} -a ${account} -X ${hex}\n`,
      stdio: ['pipe', 'ignore', 'ignore'],
    });
  } catch (error) {
    throw new Error(
      `Failed to write ${account} to the keychain: ${describe(error)}`,
    );
  }
}

export function deleteSecret(account: SecretAccount): void {
  try {
    execFileSync(
      'security',
      ['delete-generic-password', '-s', SERVICE, '-a', account],
      { stdio: 'ignore' },
    );
  } catch (error) {
    if (isItemNotFound(error)) {
      return;
    }
    throw new Error(
      `Failed to delete ${account} from the keychain: ${describe(error)}`,
    );
  }
}

function isItemNotFound(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'status' in error &&
    (error as { status: unknown }).status === ERR_ITEM_NOT_FOUND
  );
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
