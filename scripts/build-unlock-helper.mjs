// Builds the Linux device unlock helper (`crates/sshkm-unlock-helper`) and
// copies it to `src-tauri/linux/build/unlock-helper`, where the .deb and .rpm
// take it from (`src-tauri/tauri.linux.conf.json`, which runs this before
// bundling). Asks cargo where the binary is, so CARGO_TARGET_DIR and
// `tauri build --target` work.

import { execFileSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const target = process.env.TAURI_ENV_TARGET_TRIPLE;
const args = ['build', '--release', '--locked', '-p', 'sshkm-unlock-helper'];
if (target) args.push('--target', target);
args.push('--message-format=json-render-diagnostics');

const output = execFileSync('cargo', args, {
  cwd: root,
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'inherit'],
  maxBuffer: 64 * 1024 * 1024,
});
const executable = output
  .split('\n')
  .filter((line) => line.startsWith('{'))
  .map((line) => JSON.parse(line))
  .find(
    (message) =>
      message.reason === 'compiler-artifact' &&
      message.target?.name === 'sshkm-unlock-helper' &&
      message.target.kind.includes('bin') &&
      message.executable,
  )?.executable;
if (!executable) {
  console.error('build-unlock-helper: cargo reported no unlock-helper binary');
  process.exit(1);
}

const destination = join(root, 'src-tauri', 'linux', 'build', 'unlock-helper');
mkdirSync(dirname(destination), { recursive: true });
copyFileSync(executable, destination);
chmodSync(destination, 0o755);
console.log(`build-unlock-helper: ${destination}`);
