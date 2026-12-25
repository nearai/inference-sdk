// Stage the release outside the checkout so source links still follow the current branch.
import { execFileSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  globSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import pkg from './package.json' with { type: 'json' };

const stage = mkdtempSync(join(tmpdir(), 'inference-sdk-'));
const repository = `https://github.com/nearai/inference-sdk/blob/v${pkg.version}`;

try {
  // The staged package contains compiled files. It has no source to build.
  const { scripts, devDependencies, packageManager, ...manifest } = pkg;
  writeFileSync(
    join(stage, 'package.json'),
    `${JSON.stringify(manifest, null, 2)}\n`,
  );
  for (const file of ['LICENSE', 'README.md', ...pkg.files]) {
    cpSync(file, join(stage, file), { recursive: true });
  }
  for (const file of globSync(['README.md', 'docs/**/*.md'])) {
    const text = readFileSync(file, 'utf8');
    const updated = text.replace(/\]\((\.\.?\/[^)]+)\)/g, (link, target) => {
      const [path] = target.split('#');
      const source = resolve(dirname(file), path);
      if (!existsSync(source))
        throw new Error(`Broken link in ${file}: ${target}`);
      const local = relative(process.cwd(), source);
      if (!local.startsWith('..') && existsSync(join(stage, local)))
        return link;
      return `](${repository}/${relative('..', source)}${target.slice(path.length)})`;
    });
    writeFileSync(join(stage, file), updated);
  }
  execFileSync(
    'npm',
    ['pack', '--ignore-scripts', '--pack-destination', process.cwd()],
    {
      cwd: stage,
      stdio: 'inherit',
    },
  );
} finally {
  rmSync(stage, { recursive: true, force: true });
}
