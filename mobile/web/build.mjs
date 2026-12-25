// RN-web preview bundle for screenshots: node web/build.mjs  ->  web/dist/
import {build} from 'esbuild';
import {copyFileSync, mkdirSync} from 'fs';
import path from 'path';
import {fileURLToPath} from 'url';
const here = path.dirname(fileURLToPath(import.meta.url));
mkdirSync(path.join(here, 'dist'), {recursive: true});
const nativeMock = {
  name: 'native-mock',
  setup(b) {
    b.onResolve({filter: /NativeQasidSecurity$/}, () => ({path: path.join(here, 'NativeQasidSecurity.web.ts')}));
  },
};
await build({
  entryPoints: [path.join(here, 'index.tsx')],
  bundle: true,
  outfile: path.join(here, 'dist/bundle.js'),
  alias: {'react-native': 'react-native-web'},
  resolveExtensions: ['.web.tsx', '.web.ts', '.web.js', '.tsx', '.ts', '.js', '.json'],
  mainFields: ['browser', 'module', 'main'],
  define: {'process.env.NODE_ENV': '"production"', __DEV__: 'false', global: 'globalThis'},
  loader: {'.js': 'jsx', '.png': 'dataurl'},
  jsx: 'automatic',
  plugins: [nativeMock],
  logLevel: 'warning',
});
copyFileSync(path.join(here, 'index.html'), path.join(here, 'dist/index.html'));
console.log('built web/dist');
