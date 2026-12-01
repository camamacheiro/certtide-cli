#!/usr/bin/env node
/**
 * Reproducible cross-build and provenance for the CertTide CLI.
 *
 * The CLI (`engine-go/cmd/certtide`) is the MIT-licensed, zero-dependency
 * component described by `engine-go/LICENSE`. This script builds static
 * binaries with `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false` and
 * `-ldflags="-s -w -buildid="`, then writes a deterministic CycloneDX 1.5
 * SBOM and a `SHA256SUMS` file covering every artifact.
 *
 * It is deliberately dependency-free: only Node.js built-ins and the local Go
 * toolchain are used, so a reviewer can read every step that produces a
 * customer binary. It never creates Git tags, GitHub Releases, or uploads
 * anything. Public binary publishing is held by the project's pre-launch release hold until Toni
 * approves launch.
 *
 * Usage:
 *   node scripts/build-cli-release.mjs --out-dir dist/cli
 *   node scripts/build-cli-release.mjs --out-dir dist/cli --targets linux/amd64
 *   node scripts/build-cli-release.mjs --out-dir dist/cli --verify
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

/** Repository root, resolved from this file so the script runs from anywhere. */
export const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
export const ENGINE_DIR = join(REPO_ROOT, 'engine-go');
export const MODULE_PATH = 'github.com/camamacheiro/certtide-cli/engine-go';
export const SBOM_FILENAME = 'certtide-cli.cdx.json';
export const SUMS_FILENAME = 'SHA256SUMS';

/** Every release target. Tests filter this list with `--targets`. */
export const TARGETS = Object.freeze([
  Object.freeze({ goos: 'linux', goarch: 'amd64', name: 'certtide_linux_amd64' }),
  Object.freeze({ goos: 'linux', goarch: 'arm64', name: 'certtide_linux_arm64' }),
  Object.freeze({ goos: 'darwin', goarch: 'amd64', name: 'certtide_darwin_amd64' }),
  Object.freeze({ goos: 'darwin', goarch: 'arm64', name: 'certtide_darwin_arm64' }),
  Object.freeze({ goos: 'windows', goarch: 'amd64', name: 'certtide_windows_amd64.exe' }),
]);

/** Linker and build flags that make the output reproducible. */
export const GO_BUILD_FLAGS = Object.freeze([
  '-trimpath',
  '-buildvcs=false',
  '-ldflags=-s -w -buildid=',
]);

/** Package variable the linker stamps, derived from the module path so a mirror
 * that only rewrites MODULE_PATH still injects the right symbol. */
export const VERSION_LDFLAG_PATH = `${MODULE_PATH}/internal/version.Value`;

/** Build flags with the release version stamped in. Reproducible: the same
 * version, toolchain and sources must produce the same digest. */
export function goBuildFlags(version) {
  if (typeof version !== 'string' || !RELEASE_VERSION.test(version)) {
    throw new UsageError(`invalid release version: ${String(version)}`);
  }
  return [
    '-trimpath',
    '-buildvcs=false',
    `-ldflags=-s -w -buildid= -X ${VERSION_LDFLAG_PATH}=${version}`,
  ];
}

/** A release version, optionally a pre-release or build suffix. No leading v. */
export const RELEASE_VERSION = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:[-+][0-9A-Za-z.-]+)?$/;

const USAGE = `Usage:
  node scripts/build-cli-release.mjs --out-dir <dir> [--targets <os/arch,...>] [--version <x.y.z>]
  node scripts/build-cli-release.mjs --out-dir <dir> --verify

Builds the MIT-licensed CertTide CLI from engine-go/cmd/certtide for
${TARGETS.map(t => `${t.goos}/${t.goarch}`).join(', ')}, then writes
${SBOM_FILENAME} and ${SUMS_FILENAME}. --verify re-checks the checksums,
the SBOM and a deterministic rebuild.

No tags, GitHub Releases or uploads are created (the project's pre-launch release hold).`;

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

/** Parse the target filter, accepting only the supported `os/arch` pairs. */
export function parseTargets(value) {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new UsageError('--targets needs a comma-separated os/arch list');
  }
  const wanted = value.split(',').map(part => part.trim()).filter(Boolean);
  if (wanted.length === 0) throw new UsageError('--targets needs at least one os/arch');
  const known = new Map(TARGETS.map(t => [`${t.goos}/${t.goarch}`, t]));
  const selected = [];
  for (const key of wanted) {
    const target = known.get(key);
    if (!target) {
      throw new UsageError(
        `unsupported target "${key}"; supported: ${[...known.keys()].join(', ')}`,
      );
    }
    if (!selected.includes(target)) selected.push(target);
  }
  return selected;
}

/** Parse the command line. Unknown flags are rejected rather than ignored. */
export function parseArgs(argv) {
  const options = { outDir: null, targets: null, version: null, verify: false, help: false };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--out-dir') {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('--')) {
        throw new UsageError('--out-dir needs a directory');
      }
      options.outDir = value;
      index += 1;
    } else if (arg.startsWith('--out-dir=')) {
      options.outDir = arg.slice('--out-dir='.length);
      if (options.outDir === '') throw new UsageError('--out-dir needs a directory');
    } else if (arg === '--targets') {
      options.targets = parseTargets(argv[index + 1]);
      index += 1;
    } else if (arg.startsWith('--targets=')) {
      options.targets = parseTargets(arg.slice('--targets='.length));
    } else if (arg === '--version') {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('--')) {
        throw new UsageError('--version needs a version such as 0.1.0');
      }
      if (!RELEASE_VERSION.test(value)) throw new UsageError(`invalid release version: ${value}`);
      options.version = value;
      index += 1;
    } else if (arg.startsWith('--version=')) {
      const value = arg.slice('--version='.length);
      if (!RELEASE_VERSION.test(value)) throw new UsageError(`invalid release version: ${value}`);
      options.version = value;
    } else if (arg === '--verify') {
      options.verify = true;
    } else if (arg === '--help' || arg === '-h') {
      options.help = true;
    } else {
      throw new UsageError(`unknown argument: ${arg}`);
    }
  }
  return options;
}

/** Parse `engine-go/go.mod` into the fields the SBOM and the guard need. */
export function parseGoMod(text) {
  const module = /^module\s+(\S+)\s*$/m.exec(text)?.[1] ?? null;
  const go = /^go\s+(\S+)\s*$/m.exec(text)?.[1] ?? null;
  const toolchain = /^toolchain\s+(\S+)\s*$/m.exec(text)?.[1] ?? null;
  const requires = [];
  let inBlock = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\/\/.*$/, '').trim();
    if (line === '') continue;
    if (inBlock) {
      if (line === ')') inBlock = false;
      else requires.push(line);
      continue;
    }
    if (/^require\s*\($/.test(line)) {
      inBlock = true;
      continue;
    }
    const single = /^require\s+(.+)$/.exec(line);
    if (single) requires.push(single[1].trim());
  }
  return { module, go, toolchain, requires };
}

/**
 * Fail closed unless the Go module is exactly the MIT CLI module with no
 * external `require` directives and no module checksums. A third-party module
 * would bring a third-party licence into the MIT binary.
 */
export function assertStdlibOnly(repoRoot = REPO_ROOT) {
  const modPath = join(repoRoot, 'engine-go', 'go.mod');
  const mod = parseGoMod(readFileSync(modPath, 'utf8'));
  if (mod.module !== MODULE_PATH) {
    throw new Error(`engine-go/go.mod module is ${mod.module ?? 'missing'}, expected ${MODULE_PATH}`);
  }
  if (mod.requires.length > 0) {
    throw new Error(
      `engine-go/go.mod must stay stdlib-only; found require directives: ${mod.requires.join(', ')}`,
    );
  }
  const sumPath = join(repoRoot, 'engine-go', 'go.sum');
  if (existsSync(sumPath) && readFileSync(sumPath, 'utf8').trim() !== '') {
    throw new Error('engine-go/go.sum must stay empty; external modules are not allowed');
  }
  return mod;
}

/** Read the development version from `engine-go/internal/version`. */
export function readCliVersion(repoRoot = REPO_ROOT) {
  const source = readFileSync(
    join(repoRoot, 'engine-go', 'internal', 'version', 'version.go'),
    'utf8',
  );
  const match = /func\s+String\(\)\s+string\s*\{\s*return\s+"([^"]+)"\s*\}/.exec(source);
  if (!match) throw new Error('could not read the CLI version from engine-go/internal/version/version.go');
  return match[1];
}

function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

/**
 * Deterministic UUID-shaped serial number (version 5, RFC 4122 variant)
 * derived from the SBOM payload. CycloneDX asks for `urn:uuid`; omitting a
 * clock-based UUID keeps two builds byte-identical.
 */
export function deterministicSerial(payload) {
  const hex = createHash('sha256').update(JSON.stringify(payload)).digest('hex').slice(0, 32).split('');
  hex[12] = '5';
  hex[16] = ((Number.parseInt(hex[16], 16) & 0x3) | 0x8).toString(16);
  const value = hex.join('');
  return `urn:uuid:${value.slice(0, 8)}-${value.slice(8, 12)}-${value.slice(12, 16)}-${value.slice(16, 20)}-${value.slice(20)}`;
}

/**
 * Build the CycloneDX 1.5 SBOM from the Go module and toolchain only.
 * No timestamp is emitted so the document is reproducible.
 */
export function buildSbom({ goVersion, cliVersion }) {
  const stdlibRef = `pkg:golang/stdlib@${goVersion}`;
  const moduleRef = `pkg:golang/${MODULE_PATH}`;
  const components = [
    {
      type: 'library',
      'bom-ref': stdlibRef,
      name: 'go',
      version: goVersion,
      description: 'Go standard library and runtime',
      purl: stdlibRef,
      licenses: [{ license: { id: 'BSD-3-Clause' } }],
    },
    {
      type: 'library',
      'bom-ref': moduleRef,
      name: MODULE_PATH,
      version: cliVersion,
      description: 'CertTide zero-dependency CLI, scanner, prober and agent packages',
      purl: moduleRef,
      licenses: [{ license: { id: 'MIT' } }],
    },
  ].sort((left, right) => (left['bom-ref'] < right['bom-ref'] ? -1 : 1));
  const component = {
    type: 'application',
    'bom-ref': `${moduleRef}/cmd/certtide`,
    name: 'certtide',
    version: cliVersion,
    purl: `${moduleRef}/cmd/certtide`,
    licenses: [{ license: { id: 'MIT' } }],
  };
  const payload = { specVersion: '1.5', component, components };
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: deterministicSerial(payload),
    version: 1,
    metadata: {
      tools: {
        components: [{
          type: 'application',
          name: 'certtide-cli-release',
          version: '1',
          licenses: [{ license: { id: 'MIT' } }],
        }],
      },
      component,
    },
    components,
  };
}

export function serialiseSbom(bom) {
  return `${JSON.stringify(bom, null, 2)}\n`;
}

function goEnvVersion({ env, cwd, goBinary }) {
  const result = spawnSync(goBinary, ['env', 'GOVERSION'], { cwd, env, encoding: 'utf8' });
  if (result.error) throw new Error(`could not run ${goBinary}: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`go env GOVERSION failed: ${(result.stderr || '').trim()}`);
  }
  const version = result.stdout.trim();
  if (version === '') throw new Error('go env GOVERSION returned an empty value');
  return version;
}

/**
 * Build the selected targets into `outDir`, then write the SBOM and
 * `SHA256SUMS`. Returns a machine-readable summary for CI logs.
 */
export function buildCliRelease({
  outDir, targets = TARGETS, repoRoot = REPO_ROOT, goBinary = 'go', version = null,
} = {}) {
  if (!outDir) throw new UsageError('--out-dir is required');
  const engineDir = join(repoRoot, 'engine-go');
  assertStdlibOnly(repoRoot);
  mkdirSync(outDir, { recursive: true });

  const baseEnv = {
    ...process.env,
    CGO_ENABLED: '0',
    GOTOOLCHAIN: 'local',
    GOFLAGS: '',
    GO111MODULE: 'on',
  };
  const goVersion = goEnvVersion({ env: baseEnv, cwd: engineDir, goBinary });
  const cliVersion = version ?? readCliVersion(repoRoot);
  const buildFlags = goBuildFlags(cliVersion);

  const built = [];
  for (const target of targets) {
    const output = join(outDir, target.name);
    const result = spawnSync(
      goBinary,
      ['build', ...buildFlags, '-o', output, './cmd/certtide'],
      {
        cwd: engineDir,
        env: { ...baseEnv, GOOS: target.goos, GOARCH: target.goarch },
        encoding: 'utf8',
      },
    );
    if (result.error) throw new Error(`could not run ${goBinary}: ${result.error.message}`);
    if (result.status !== 0) {
      throw new Error(
        `go build failed for ${target.goos}/${target.goarch}: ${(result.stderr || '').trim()}`,
      );
    }
    built.push(target.name);
  }

  const bom = buildSbom({ goVersion, cliVersion });
  writeFileSync(join(outDir, SBOM_FILENAME), serialiseSbom(bom));

  const sums = [...built, SBOM_FILENAME]
    .sort()
    .map(name => `${sha256File(join(outDir, name))}  ${name}`)
    .join('\n');
  writeFileSync(join(outDir, SUMS_FILENAME), `${sums}\n`);

  return {
    outDir,
    goVersion,
    cliVersion,
    artifacts: built.sort(),
    sbom: join(outDir, SBOM_FILENAME),
    checksums: join(outDir, SUMS_FILENAME),
  };
}

function parseSums(text) {
  const entries = [];
  const seen = new Set();
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === '') continue;
    const match = /^([0-9a-f]{64}) {2}([^/\\]+)$/.exec(line);
    if (!match) throw new Error(`malformed ${SUMS_FILENAME} line: ${line}`);
    if (seen.has(match[2])) throw new Error(`duplicate ${SUMS_FILENAME} entry: ${match[2]}`);
    seen.add(match[2]);
    entries.push({ digest: match[1], name: match[2] });
  }
  return entries;
}

/**
 * Verify a build directory: checksum coverage, SBOM shape and licence
 * metadata, stdlib-only module, and a rebuild whose digests must match.
 */
export function verifyCliRelease({
  outDir, repoRoot = REPO_ROOT, goBinary = 'go',
} = {}) {
  if (!outDir) throw new UsageError('--out-dir is required');
  const sumsPath = join(outDir, SUMS_FILENAME);
  if (!existsSync(sumsPath)) throw new Error(`missing ${SUMS_FILENAME} in ${outDir}`);
  const entries = parseSums(readFileSync(sumsPath, 'utf8'));
  if (entries.length === 0) throw new Error(`${SUMS_FILENAME} is empty`);
  const names = new Set(entries.map(entry => entry.name));
  if (!names.has(SBOM_FILENAME)) throw new Error(`${SUMS_FILENAME} does not cover ${SBOM_FILENAME}`);

  for (const entry of entries) {
    const path = join(outDir, entry.name);
    if (!existsSync(path)) throw new Error(`missing artifact ${entry.name}`);
    if (sha256File(path) !== entry.digest) throw new Error(`checksum mismatch for ${entry.name}`);
  }

  const bom = JSON.parse(readFileSync(join(outDir, SBOM_FILENAME), 'utf8'));
  if (bom.bomFormat !== 'CycloneDX' || bom.specVersion !== '1.5') {
    throw new Error('SBOM must be CycloneDX 1.5 JSON');
  }
  if ('timestamp' in (bom.metadata ?? {})) {
    throw new Error('SBOM metadata.timestamp must be omitted so builds stay reproducible');
  }
  const expectedSerial = deterministicSerial({
    specVersion: bom.specVersion,
    component: bom.metadata?.component,
    components: bom.components,
  });
  if (bom.serialNumber !== expectedSerial) {
    throw new Error('SBOM serialNumber does not match its contents');
  }
  const components = Array.isArray(bom.components) ? bom.components : [];
  const moduleComponent = components.find(
    component => component['bom-ref'] === `pkg:golang/${MODULE_PATH}`,
  );
  if (!moduleComponent) throw new Error('SBOM is missing the engine-go module component');
  const moduleLicenses = (moduleComponent.licenses ?? []).map(entry => entry.license?.id);
  if (!moduleLicenses.includes('MIT')) throw new Error('SBOM engine-go module must be MIT');
  if (!components.some(component => String(component['bom-ref']).startsWith('pkg:golang/stdlib@'))) {
    throw new Error('SBOM is missing the Go stdlib component');
  }

  const mod = assertStdlibOnly(repoRoot);
  const cliVersion = bom.metadata?.component?.version;
  if (typeof cliVersion !== 'string' || !RELEASE_VERSION.test(cliVersion)) {
    throw new Error('SBOM does not carry a valid release version');
  }
  const selected = TARGETS.filter(target => names.has(target.name));
  if (selected.length !== entries.length - 1) {
    throw new Error(`${SUMS_FILENAME} lists an artifact that is not a known CLI target`);
  }

  const scratch = mkdtempSync(join(tmpdir(), 'certtide-cli-verify-'));
  try {
    buildCliRelease({ outDir: scratch, targets: selected, repoRoot, goBinary, version: cliVersion });
    for (const entry of entries) {
      const digest = sha256File(join(scratch, entry.name));
      if (digest !== entry.digest) {
        throw new Error(`rebuild is not deterministic for ${entry.name}`);
      }
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }

  return {
    outDir,
    verified: entries.length,
    targets: selected.map(target => `${target.goos}/${target.goarch}`),
    goVersion: bom.components
      .find(component => String(component['bom-ref']).startsWith('pkg:golang/stdlib@'))
      ?.version ?? null,
    module: mod.module,
  };
}

/** Run the CLI. Returns a process exit code and never throws. */
export function main(argv = process.argv.slice(2), io = process) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    io.stderr.write(`error: ${error.message}\n${USAGE}\n`);
    return 2;
  }
  if (options.help) {
    io.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (!options.outDir) {
    io.stderr.write(`error: --out-dir is required\n${USAGE}\n`);
    return 2;
  }
  const outDir = resolve(options.outDir);
  try {
    const result = options.verify
      ? verifyCliRelease({ outDir })
      : buildCliRelease({ outDir, targets: options.targets ?? TARGETS, version: options.version });
    io.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return 0;
  } catch (error) {
    io.stderr.write(`error: ${error.message}\n`);
    return 1;
  }
}

function invokedDirectly() {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(entry)).href;
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  process.exitCode = main();
}
