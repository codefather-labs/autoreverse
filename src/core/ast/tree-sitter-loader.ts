import fsSync from 'node:fs';
import path from 'node:path';
import Parser from 'web-tree-sitter';

export type AstLanguage =
  | 'c'
  | 'cpp'
  | 'rust'
  | 'go'
  | 'zig'
  | 'objc'
  | 'swift'
  | 'csharp'
  | 'java'
  | 'kotlin'
  | 'js'
  | 'ts';

const LANG_TO_WASM_FILENAME: Record<AstLanguage, string> = {
  c: 'tree-sitter-c.wasm',
  cpp: 'tree-sitter-cpp.wasm',
  rust: 'tree-sitter-rust.wasm',
  go: 'tree-sitter-go.wasm',
  zig: 'tree-sitter-zig.wasm',
  objc: 'tree-sitter-objc.wasm',
  swift: 'tree-sitter-swift.wasm',
  csharp: 'tree-sitter-c_sharp.wasm',
  java: 'tree-sitter-java.wasm',
  kotlin: 'tree-sitter-kotlin.wasm',
  js: 'tree-sitter-javascript.wasm',
  ts: 'tree-sitter-typescript.wasm',
};

const EXT_TO_AST_LANG: Record<string, AstLanguage> = {
  '.c': 'c',
  '.h': 'c',
  '.cpp': 'cpp',
  '.cc': 'cpp',
  '.cxx': 'cpp',
  '.hpp': 'cpp',
  '.hh': 'cpp',
  '.hxx': 'cpp',
  '.rs': 'rust',
  '.go': 'go',
  '.zig': 'zig',
  '.m': 'objc',
  '.mm': 'objc',
  '.swift': 'swift',
  '.cs': 'csharp',
  '.java': 'java',
  '.kt': 'kotlin',
  '.kts': 'kotlin',
  '.js': 'js',
  '.mjs': 'js',
  '.cjs': 'js',
  '.jsx': 'js',
  '.ts': 'ts',
  '.tsx': 'ts',
};

export const SUPPORTED_AST_LANGUAGES: AstLanguage[] = Object.keys(
  LANG_TO_WASM_FILENAME
) as AstLanguage[];

export function detectAstLanguage(filePath: string): AstLanguage | null {
  const ext = path.extname(filePath).toLowerCase();
  return EXT_TO_AST_LANG[ext] ?? null;
}

function getSearchRoots(): string[] {
  const roots: string[] = [];
  if (process.env.AUTOREVERSE_RESOURCES_PATH) {
    roots.push(path.resolve(process.env.AUTOREVERSE_RESOURCES_PATH));
  }
  const resPath = (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath;
  if (resPath) roots.push(resPath);
  roots.push(process.cwd());
  if (typeof __dirname !== 'undefined') {
    roots.push(path.resolve(__dirname, '../../..'));
    roots.push(path.resolve(__dirname, '../../../..'));
  }
  return Array.from(new Set(roots));
}

export function resolveRuntimeWasmPath(): string {
  for (const root of getSearchRoots()) {
    const candidates = [
      path.join(root, 'tree-sitter', 'tree-sitter.wasm'),
      path.join(root, 'node_modules', 'web-tree-sitter', 'tree-sitter.wasm'),
    ];
    for (const c of candidates) {
      if (fsSync.existsSync(c)) return c;
    }
  }
  return path.resolve(process.cwd(), 'node_modules', 'web-tree-sitter', 'tree-sitter.wasm');
}

export function resolveGrammarWasmPath(lang: AstLanguage): string {
  const fileName = LANG_TO_WASM_FILENAME[lang];
  for (const root of getSearchRoots()) {
    const candidates = [
      path.join(root, 'tree-sitter-wasms', fileName),
      path.join(root, 'node_modules', 'tree-sitter-wasms', 'out', fileName),
    ];
    for (const c of candidates) {
      if (fsSync.existsSync(c)) return c;
    }
  }
  return path.resolve(process.cwd(), 'node_modules', 'tree-sitter-wasms', 'out', fileName);
}

const MAX_CACHED_LANGUAGES = 4;
let initPromise: Promise<void> | null = null;
let sharedParser: Parser | null = null;
const languageCache = new Map<AstLanguage, Parser.Language>();

export async function ensureTreeSitterInit(): Promise<void> {
  if (!initPromise) {
    const runtimeWasm = resolveRuntimeWasmPath();
    initPromise = Parser.init({
      locateFile: () => runtimeWasm,
    });
  }
  await initPromise;
}

export async function loadTreeSitterLanguage(lang: AstLanguage): Promise<Parser.Language> {
  await ensureTreeSitterInit();
  const existing = languageCache.get(lang);
  if (existing) {
    // Refresh LRU order
    languageCache.delete(lang);
    languageCache.set(lang, existing);
    return existing;
  }

  const wasmPath = resolveGrammarWasmPath(lang);
  const loaded = await Parser.Language.load(wasmPath);
  if (languageCache.size >= MAX_CACHED_LANGUAGES) {
    const oldest = languageCache.keys().next().value;
    if (oldest) languageCache.delete(oldest);
  }
  languageCache.set(lang, loaded);
  return loaded;
}

/**
 * Parses source with a single shared Tree-sitter WASM Parser and guarantees
 * the returned Tree is freed after `fn` completes so WASM heap stays bounded.
 */
export async function withTreeSitterAst<T>(
  source: string,
  lang: AstLanguage,
  fn: (rootNode: Parser.SyntaxNode) => T
): Promise<T> {
  const language = await loadTreeSitterLanguage(lang);
  if (!sharedParser) {
    sharedParser = new Parser();
  }
  sharedParser.setLanguage(language);
  const tree = sharedParser.parse(source);
  try {
    return fn(tree.rootNode);
  } finally {
    tree.delete();
  }
}
