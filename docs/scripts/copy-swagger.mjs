import { copyFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const srcDir = resolve(root, 'node_modules/swagger-ui-dist');
const outDir = resolve(root, 'public/swagger');

mkdirSync(outDir, { recursive: true });

for (const file of [
  'swagger-ui.css',
  'swagger-ui-bundle.js',
  'swagger-ui-standalone-preset.js',
  'favicon-32x32.png',
]) {
  copyFileSync(resolve(srcDir, file), resolve(outDir, file));
}

console.log('Copied local Swagger UI assets to docs/public/swagger');
