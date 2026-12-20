import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import type Parser from 'web-tree-sitter';
import { emitPipelineCallback } from '../debug/callback-client.js';
import { WorkspaceIndexDb } from '../storage/sqlite-store.js';
import {
  detectAstLanguage,
  withTreeSitterAst,
  type AstLanguage,
} from './tree-sitter-loader.js';

export type SymbolKind =
  | 'function'
  | 'method'
  | 'variable'
  | 'param'
  | 'field'
  | 'struct'
  | 'class'
  | 'enum'
  | 'trait'
  | 'import';

export interface SymbolEntry {
  hash: string;
  kind: SymbolKind;
  language: AstLanguage;
  originalName: string;
  canonicalName: string;
  aliases: string[];
  filePath: string;
  startLine: number;
  endLine: number;
  signature: string;
  parentHash?: string;
  /** Internal function hashes (`fn#...`) or external API symbol names */
  callees: string[];
  /** Internal function hashes (`fn#...`) that invoke this symbol */
  callers: string[];
  /** Variable hashes (`var#...`) owned or referenced inside this function/method */
  varRefs: string[];
  /** Clean printable ASCII string cues found in the symbol body */
  stringCues: string[];
  /** Notable OS / runtime / Win32 / POSIX API calls detected in the body */
  apiCalls: string[];
}

export interface SymbolHashTable {
  version: 1;
  workspaceDir: string;
  createdAt: string;
  languages: AstLanguage[];
  filesParsed: number;
  totalSourceBytes: number;
  symbols: Record<string, SymbolEntry>;
  /** Maps canonicalName or originalName -> array of matching symbol hashes */
  nameIndex: Record<string, string[]>;
  stats: {
    totalSymbols: number;
    functions: number;
    variables: number;
    types: number;
    imports: number;
    callEdges: number;
  };
}

export interface CallStackSlice {
  target: SymbolEntry;
  callers: SymbolEntry[];
  callees: SymbolEntry[];
  externalApis: string[];
  ownedVariables: SymbolEntry[];
  referencedGlobals: SymbolEntry[];
}

const IGNORED_DIRS = new Set([
  '.git',
  '.work',
  '.autoreverse',
  '.autoreverse-backup',
  'node_modules',
  'build',
  'dist',
  'dist-electron',
  'target',
]);

const NOTABLE_API_RE =
  /^(?:OpenSCManager[AW]?|OpenService[AW]?|CreateService[AW]?|ChangeServiceConfig2?[AW]?|QueryServiceObjectSecurity|SetServiceObjectSecurity|StartServiceCtrlDispatcher[AW]?|RegisterServiceCtrlHandlerEx?[AW]?|SetServiceStatus|StartService[AW]?|ControlService|DeleteService|WTSEnumerateSessions[AW]?|WTSQueryUserToken(?:_exref)?|WTSFreeMemory|DuplicateTokenEx|GetTokenInformation|EqualSid|ConvertSecurityDescriptorToStringSecurityDescriptor[AW]?|ConvertStringSecurityDescriptorToSecurityDescriptor[AW]?|ConvertStringSidToSid[AW]?|CreateEnvironmentBlock|DestroyEnvironmentBlock|CreateProcess(?:AsUser)?[AW]?|CreateJobObject[AW]?|SetInformationJobObject|AssignProcessToJobObject|WaitFor(?:Single|Multiple)Objects?|CreateEvent[AW]?|SetEvent|ResetEvent|CloseHandle|CreateFile[AW]?|ReadFile|WriteFile|RegOpenKey(?:Ex)?[AW]?|RegQueryValue(?:Ex)?[AW]?|RegSetValue(?:Ex)?[AW]?|VirtualAlloc|VirtualProtect|HeapAlloc|LoadLibrary[AW]?|GetProcAddress|WSAStartup|socket|connect|send|recv|malloc|calloc|realloc|free|memcpy|memmove|strcmp|strncmp|strlen|fopen|fread|fwrite|printf|fprintf|snprintf|dlopen|dlsym|fork|execve|mmap|mprotect|objc_msgSend|NSLog)$/;

const RTTI_VFTABLE_RE = /\b([A-Za-z_][A-Za-z0-9_:]*)::vftable\b/g;

const IGNORED_RTTI_CLASSES = new Set([
  'std',
  'exception',
  'bad_alloc',
  'bad_array_new_length',
  'bad_exception',
  'bad_cast',
  'bad_typeid',
  'type_info',
  '_Facet_base',
  'locale',
]);

/**
 * Extracts recovered MSVC/Ghidra C++ RTTI class names from `ClassName::vftable`
 * references while filtering out standard C++ CRT/STL exception classes.
 */
export function extractMsvcRttiClasses(source: string): Array<{ className: string; line: number }> {
  const found = new Map<string, number>();
  const lines = source.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    if (!line.includes('::vftable')) continue;
    RTTI_VFTABLE_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = RTTI_VFTABLE_RE.exec(line)) !== null) {
      const full = m[1];
      if (!full || full.startsWith('std::') || full.startsWith('__')) continue;
      const rootName = full.split('::')[0] ?? full;
      const leafName = full.split('::').pop() ?? full;
      if (IGNORED_RTTI_CLASSES.has(rootName) || IGNORED_RTTI_CLASSES.has(leafName)) continue;
      if (!found.has(full)) {
        found.set(full, idx + 1);
      }
    }
  }
  return Array.from(found.entries()).map(([className, line]) => ({ className, line }));
}

function hashPrefixForKind(kind: SymbolKind): string {
  switch (kind) {
    case 'function':
    case 'method':
      return 'fn';
    case 'variable':
    case 'param':
    case 'field':
      return 'var';
    case 'struct':
    case 'class':
    case 'enum':
    case 'trait':
      return 'type';
    case 'import':
      return 'imp';
  }
}

export function computeSymbolHash(
  kind: SymbolKind,
  filePath: string,
  parentHash: string | undefined,
  originalName: string,
  startLine: number
): string {
  const prefix = hashPrefixForKind(kind);
  const digest = createHash('sha1')
    .update(`${kind}|${filePath}|${parentHash ?? ''}|${originalName}|${startLine}`)
    .digest('hex')
    .slice(0, 6);
  return `${prefix}#${digest}`;
}

function oneLineSignature(node: Parser.SyntaxNode, maxLen = 140): string {
  const raw = node.text;
  const braceIdx = raw.indexOf('{');
  const head = (braceIdx > 0 ? raw.slice(0, braceIdx) : raw.split('\n')[0] ?? raw)
    .replace(/\s+/g, ' ')
    .trim();
  return head.length > maxLen ? `${head.slice(0, maxLen - 1)}…` : head;
}

function isCleanPrintableCue(raw: string): boolean {
  if (!raw || raw.length < 3 || raw.length > 80) return false;
  if (/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/.test(raw)) return false;
  let printable = 0;
  let letters = 0;
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code >= 32 && code <= 126) printable++;
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) letters++;
  }
  return printable / raw.length >= 0.9 && letters >= 2;
}

function extractIdentifierText(node: Parser.SyntaxNode | null): string | null {
  if (!node) return null;
  if (
    node.type === 'identifier' ||
    node.type === 'type_identifier' ||
    node.type === 'field_identifier' ||
    node.type === 'simple_identifier' ||
    node.type === 'property_identifier'
  ) {
    return node.text.trim();
  }
  // Unwrap C/C++ declarators (function_declarator, pointer_declarator, init_declarator, etc.)
  const decl = node.childForFieldName('declarator') ?? node.childForFieldName('name');
  if (decl && decl !== node) {
    const inner = extractIdentifierText(decl);
    if (inner) return inner;
  }
  // Fallback: first identifier descendant (shallow)
  for (const ch of node.namedChildren) {
    if (
      ch.type === 'identifier' ||
      ch.type === 'type_identifier' ||
      ch.type === 'field_identifier' ||
      ch.type === 'simple_identifier' ||
      ch.type === 'property_identifier' ||
      ch.type === 'qualified_identifier' ||
      ch.type === 'scoped_identifier'
    ) {
      return ch.text.trim();
    }
    if (
      ch.type === 'function_declarator' ||
      ch.type === 'pointer_declarator' ||
      ch.type === 'reference_declarator' ||
      ch.type === 'init_declarator' ||
      ch.type === 'pattern' ||
      ch.type === 'variable_declaration' ||
      ch.type === 'variable_declarator'
    ) {
      const inner = extractIdentifierText(ch);
      if (inner) return inner;
    }
  }
  return null;
}

function extractCalleeName(node: Parser.SyntaxNode): string | null {
  if (node.type === 'message_expression') {
    const methodNode = node.childForFieldName('method');
    return methodNode ? methodNode.text.trim() : null;
  }
  if (node.type === 'method_invocation') {
    const nameNode = node.childForFieldName('name');
    return nameNode ? nameNode.text.trim() : null;
  }
  const fnNode =
    node.childForFieldName('function') ??
    node.childForFieldName('callee') ??
    node.namedChild(0);
  if (!fnNode) return null;
  const text = fnNode.text.trim();
  if (!text) return null;
  // Extract trailing identifier from `obj.foo`, `pkg::foo`, `ptr->foo`
  const m = text.match(/([A-Za-z_$][A-Za-z0-9_$]*)$/);
  return m ? m[1] : null;
}

function collectFunctionBodySignals(
  fnNode: Parser.SyntaxNode,
  fnHash: string,
  lang: AstLanguage,
  filePath: string,
  addSymbol: (entry: SymbolEntry) => void
): { rawCalls: string[]; rawIdentRefs: Set<string>; stringCues: string[]; apiCalls: string[] } {
  const rawCalls = new Set<string>();
  const rawIdentRefs = new Set<string>();
  const stringCues: string[] = [];
  const seenStrings = new Set<string>();
  const apiCalls = new Set<string>();
  const seenOwnedVars = new Set<string>();

  const registerOwnedVar = (kind: 'param' | 'variable', name: string, node: Parser.SyntaxNode) => {
    if (!name || name.length > 80) return;
    const key = `${kind}:${name}`;
    if (seenOwnedVars.has(key)) return;
    seenOwnedVars.add(key);
    const startLine = node.startPosition.row + 1;
    const endLine = node.endPosition.row + 1;
    const hash = computeSymbolHash(kind, filePath, fnHash, name, startLine);
    addSymbol({
      hash,
      kind,
      language: lang,
      originalName: name,
      canonicalName: name,
      aliases: [],
      filePath,
      startLine,
      endLine,
      signature: oneLineSignature(node, 100),
      parentHash: fnHash,
      callees: [],
      callers: [],
      varRefs: [],
      stringCues: [],
      apiCalls: [],
    });
  };

  // Iterative stack traversal (safe on deep ASTs, zero call-stack overflow)
  const stack: Parser.SyntaxNode[] = [...fnNode.namedChildren].reverse();
  while (stack.length > 0) {
    const cur = stack.pop()!;
    const t = cur.type;

    // Do not descend into nested function definitions (handled as separate entries)
    if (
      cur !== fnNode &&
      (t === 'function_definition' ||
        t === 'function_declaration' ||
        t === 'function_item' ||
        t === 'method_declaration' ||
        t === 'method_definition')
    ) {
      continue;
    }

    // Parameters
    if (
      t === 'parameter_declaration' ||
      t === 'parameter' ||
      t === 'formal_parameter' ||
      t === 'method_parameter' ||
      t === 'required_parameter' ||
      t === 'optional_parameter'
    ) {
      let pname: string | null = null;
      if (t === 'method_parameter') {
        const idents = cur.namedChildren.filter((c) => c.type === 'identifier');
        pname = idents.length > 0 ? idents[idents.length - 1].text.trim() : null;
      } else {
        const patternNode = cur.childForFieldName('pattern') ?? cur.childForFieldName('name');
        pname = extractIdentifierText(patternNode ?? cur);
      }
      if (pname && pname !== 'self' && pname !== 'this') {
        registerOwnedVar('param', pname, cur);
      }
      continue;
    }

    // Local variables
    if (
      t === 'let_declaration' ||
      t === 'short_var_declaration' ||
      t === 'local_variable_declaration' ||
      t === 'variable_declaration' ||
      t === 'property_declaration' ||
      t === 'var_spec' ||
      t === 'const_spec'
    ) {
      const vname =
        extractIdentifierText(cur.childForFieldName('pattern') ?? cur.childForFieldName('name')) ??
        extractIdentifierText(cur);
      if (vname) registerOwnedVar('variable', vname, cur);
    } else if (t === 'declaration') {
      // C/C++/ObjC local variable declaration
      const decls = cur.childrenForFieldName('declarator');
      if (decls.length > 0) {
        for (const d of decls) {
          if (d.type === 'function_declarator') continue;
          const vname = extractIdentifierText(d);
          if (vname) registerOwnedVar('variable', vname, cur);
        }
      }
    } else if (t === 'variable_declarator') {
      const vname = extractIdentifierText(cur.childForFieldName('name') ?? cur);
      if (vname) registerOwnedVar('variable', vname, cur);
    }

    // Calls
    if (
      t === 'call_expression' ||
      t === 'method_invocation' ||
      t === 'invocation_expression' ||
      t === 'message_expression'
    ) {
      const callee = extractCalleeName(cur);
      if (callee && callee.length > 1) {
        rawCalls.add(callee);
        if (NOTABLE_API_RE.test(callee)) {
          apiCalls.add(callee);
        }
      }
    }

    // String literals
    if (
      t === 'string_literal' ||
      t === 'interpreted_string_literal' ||
      t === 'line_string_literal' ||
      t === 'string' ||
      t === 'string_content'
    ) {
      if (stringCues.length < 5) {
        const unquoted = cur.text.replace(/^L?["'`]|["'`]$/g, '').trim();
        if (isCleanPrintableCue(unquoted) && !seenStrings.has(unquoted)) {
          seenStrings.add(unquoted);
          stringCues.push(unquoted.slice(0, 48));
        }
      }
      continue;
    }

    // Identifier references (used to link global variables & notable API pointers like WTSQueryUserToken_exref)
    if (t === 'identifier' || t === 'simple_identifier') {
      const idText = cur.text.trim();
      if (idText.length >= 2) {
        rawIdentRefs.add(idText);
        if (NOTABLE_API_RE.test(idText)) {
          apiCalls.add(idText);
        }
      }
    }

    for (let i = cur.namedChildCount - 1; i >= 0; i--) {
      const child = cur.namedChild(i);
      if (child) stack.push(child);
    }
  }

  return {
    rawCalls: Array.from(rawCalls),
    rawIdentRefs,
    stringCues,
    apiCalls: Array.from(apiCalls),
  };
}

interface ParsedFileResult {
  symbols: SymbolEntry[];
  rawCallsByFn: Map<string, string[]>;
  rawIdentRefsByFn: Map<string, Set<string>>;
}

export async function extractSymbolsFromSource(
  source: string,
  filePath: string,
  lang: AstLanguage
): Promise<ParsedFileResult> {
  return withTreeSitterAst(source, lang, (root) => {
    const symbols: SymbolEntry[] = [];
    const seenHashes = new Set<string>();
    const rawCallsByFn = new Map<string, string[]>();
    const rawIdentRefsByFn = new Map<string, Set<string>>();

    const addSymbol = (entry: SymbolEntry) => {
      if (seenHashes.has(entry.hash)) return;
      seenHashes.add(entry.hash);
      symbols.push(entry);
    };

    const visit = (node: Parser.SyntaxNode, enclosingTypeHash?: string) => {
      const t = node.type;

      // 1. Imports / Includes / Uses
      if (
        t === 'preproc_include' ||
        t === 'use_declaration' ||
        t === 'import_spec' ||
        t === 'import_declaration' ||
        t === 'import_header' ||
        t === 'using_directive' ||
        t === 'import_statement'
      ) {
        const sig = oneLineSignature(node, 100);
        const startLine = node.startPosition.row + 1;
        const name = sig.replace(/^(?:#include|#import|use|import|using)\s+/, '').replace(/;$/, '').trim();
        if (name) {
          addSymbol({
            hash: computeSymbolHash('import', filePath, undefined, name, startLine),
            kind: 'import',
            language: lang,
            originalName: name,
            canonicalName: name,
            aliases: [],
            filePath,
            startLine,
            endLine: node.endPosition.row + 1,
            signature: sig,
            callees: [],
            callers: [],
            varRefs: [],
            stringCues: [],
            apiCalls: [],
          });
        }
        return;
      }

      // 2. Types: struct / class / enum / trait / interface
      let typeKind: 'struct' | 'class' | 'enum' | 'trait' | null = null;
      if (t === 'struct_specifier' || t === 'struct_item' || t === 'struct_declaration') {
        typeKind = 'struct';
      } else if (
        t === 'class_specifier' ||
        t === 'class_declaration' ||
        t === 'class_interface' ||
        t === 'class_implementation' ||
        t === 'object_declaration'
      ) {
        typeKind = 'class';
      } else if (t === 'enum_specifier' || t === 'enum_item' || t === 'enum_declaration') {
        typeKind = 'enum';
      } else if (
        t === 'trait_item' ||
        t === 'interface_declaration' ||
        t === 'protocol_declaration'
      ) {
        typeKind = 'trait';
      } else if (t === 'type_spec' || t === 'type_item' || t === 'type_alias_declaration' || t === 'type_definition') {
        typeKind = 'struct';
      }

      if (typeKind) {
        const tname = extractIdentifierText(node.childForFieldName('name') ?? node);
        if (tname && tname.length <= 80) {
          const startLine = node.startPosition.row + 1;
          const thash = computeSymbolHash(typeKind, filePath, enclosingTypeHash, tname, startLine);
          addSymbol({
            hash: thash,
            kind: typeKind,
            language: lang,
            originalName: tname,
            canonicalName: tname,
            aliases: [],
            filePath,
            startLine,
            endLine: node.endPosition.row + 1,
            signature: oneLineSignature(node, 120),
            parentHash: enclosingTypeHash,
            callees: [],
            callers: [],
            varRefs: [],
            stringCues: [],
            apiCalls: [],
          });
          for (const ch of node.namedChildren) {
            visit(ch, thash);
          }
          return;
        }
      }

      // 3. Functions & Methods
      const isFnNode =
        t === 'function_definition' ||
        t === 'function_declaration' ||
        t === 'function_item' ||
        t === 'method_declaration' ||
        t === 'method_definition' ||
        t === 'constructor_declaration';

      if (isFnNode) {
        let fname: string | null = null;
        if (t === 'method_definition' && lang === 'objc') {
          const ident = node.namedChildren.find((c) => c.type === 'identifier');
          fname = ident ? ident.text.trim() : null;
        } else {
          fname = extractIdentifierText(
            node.childForFieldName('declarator') ?? node.childForFieldName('name') ?? node
          );
        }

        if (fname) {
          const kind: 'function' | 'method' =
            enclosingTypeHash || t === 'method_declaration' || t === 'method_definition' || t === 'constructor_declaration'
              ? 'method'
              : 'function';
          const startLine = node.startPosition.row + 1;
          const endLine = node.endPosition.row + 1;
          const fnHash = computeSymbolHash(kind, filePath, enclosingTypeHash, fname, startLine);

          const signals = collectFunctionBodySignals(node, fnHash, lang, filePath, addSymbol);
          if (lang === 'c' || lang === 'cpp') {
            for (const rtti of extractMsvcRttiClasses(node.text)) {
              const tag = `rtti:${rtti.className}`;
              if (!signals.apiCalls.includes(tag)) {
                signals.apiCalls.push(tag);
              }
            }
          }
          rawCallsByFn.set(fnHash, signals.rawCalls);
          rawIdentRefsByFn.set(fnHash, signals.rawIdentRefs);

          addSymbol({
            hash: fnHash,
            kind,
            language: lang,
            originalName: fname,
            canonicalName: fname,
            aliases: [],
            filePath,
            startLine,
            endLine,
            signature: oneLineSignature(node, 140),
            parentHash: enclosingTypeHash,
            callees: [],
            callers: [],
            varRefs: [],
            stringCues: signals.stringCues,
            apiCalls: signals.apiCalls,
          });
          return;
        }
      }

      // 4. Zig `const Point = struct { ... }` / JS `const fn = () => { ... }` / Top-level globals & fields
      if (
        t === 'variable_declaration' ||
        t === 'const_item' ||
        t === 'static_item' ||
        t === 'var_spec' ||
        t === 'const_spec' ||
        t === 'field_declaration' ||
        t === 'property_declaration' ||
        t === 'declaration' ||
        t === 'lexical_declaration'
      ) {
        // Check JS arrow function assigned to const/let
        if (lang === 'js' || lang === 'ts') {
          for (const decl of node.namedChildren) {
            if (decl.type !== 'variable_declarator') continue;
            const vname = extractIdentifierText(decl.childForFieldName('name') ?? decl);
            const val = decl.childForFieldName('value');
            if (!vname) continue;
            const startLine = decl.startPosition.row + 1;
            if (val && (val.type === 'arrow_function' || val.type === 'function' || val.type === 'function_expression')) {
              const fnHash = computeSymbolHash('function', filePath, enclosingTypeHash, vname, startLine);
              const signals = collectFunctionBodySignals(val, fnHash, lang, filePath, addSymbol);
              rawCallsByFn.set(fnHash, signals.rawCalls);
              rawIdentRefsByFn.set(fnHash, signals.rawIdentRefs);
              addSymbol({
                hash: fnHash,
                kind: 'function',
                language: lang,
                originalName: vname,
                canonicalName: vname,
                aliases: [],
                filePath,
                startLine,
                endLine: decl.endPosition.row + 1,
                signature: oneLineSignature(decl, 140),
                parentHash: enclosingTypeHash,
                callees: [],
                callers: [],
                varRefs: [],
                stringCues: signals.stringCues,
                apiCalls: signals.apiCalls,
              });
            } else {
              addSymbol({
                hash: computeSymbolHash(enclosingTypeHash ? 'field' : 'variable', filePath, enclosingTypeHash, vname, startLine),
                kind: enclosingTypeHash ? 'field' : 'variable',
                language: lang,
                originalName: vname,
                canonicalName: vname,
                aliases: [],
                filePath,
                startLine,
                endLine: decl.endPosition.row + 1,
                signature: oneLineSignature(decl, 100),
                parentHash: enclosingTypeHash,
                callees: [],
                callers: [],
                varRefs: [],
                stringCues: [],
                apiCalls: [],
              });
            }
          }
          return;
        }

        // Zig `const Point = struct { ... }` -> record as struct type
        if (lang === 'zig' && node.namedChildren.some((c) => c.type === 'struct_declaration' || c.type === 'enum_declaration')) {
          const zname = extractIdentifierText(node);
          if (zname) {
            const startLine = node.startPosition.row + 1;
            addSymbol({
              hash: computeSymbolHash('struct', filePath, enclosingTypeHash, zname, startLine),
              kind: 'struct',
              language: lang,
              originalName: zname,
              canonicalName: zname,
              aliases: [],
              filePath,
              startLine,
              endLine: node.endPosition.row + 1,
              signature: oneLineSignature(node, 120),
              parentHash: enclosingTypeHash,
              callees: [],
              callers: [],
              varRefs: [],
              stringCues: [],
              apiCalls: [],
            });
            return;
          }
        }

        // C/C++ forward function prototypes are NOT global variables
        if (t === 'declaration') {
          const decls = node.childrenForFieldName('declarator');
          if (decls.some((d) => d.type === 'function_declarator')) {
            return;
          }
        }

        const vname = extractIdentifierText(node.childForFieldName('declarator') ?? node.childForFieldName('name') ?? node);
        if (vname && vname.length <= 80) {
          const kind: 'field' | 'variable' =
            enclosingTypeHash || t === 'field_declaration' ? 'field' : 'variable';
          const startLine = node.startPosition.row + 1;
          addSymbol({
            hash: computeSymbolHash(kind, filePath, enclosingTypeHash, vname, startLine),
            kind,
            language: lang,
            originalName: vname,
            canonicalName: vname,
            aliases: [],
            filePath,
            startLine,
            endLine: node.endPosition.row + 1,
            signature: oneLineSignature(node, 100),
            parentHash: enclosingTypeHash,
            callees: [],
            callers: [],
            varRefs: [],
            stringCues: [],
            apiCalls: [],
          });
        }
        return;
      }

      for (const ch of node.namedChildren) {
        visit(ch, enclosingTypeHash);
      }
    };

    visit(root);

    // 5. Recover MSVC/Ghidra RTTI C++ classes from `ClassName::vftable` references
    if (lang === 'c' || lang === 'cpp') {
      for (const rtti of extractMsvcRttiClasses(source)) {
        const thash = computeSymbolHash('class', filePath, undefined, rtti.className, rtti.line);
        addSymbol({
          hash: thash,
          kind: 'class',
          language: lang,
          originalName: rtti.className,
          canonicalName: rtti.className,
          aliases: ['vftable', 'msvc-rtti'],
          filePath,
          startLine: rtti.line,
          endLine: rtti.line,
          signature: `class ${rtti.className} /* MSVC RTTI vftable */`,
          callees: [],
          callers: [],
          varRefs: [],
          stringCues: [],
          apiCalls: [`rtti:${rtti.className}`],
        });
      }
    }

    return { symbols, rawCallsByFn, rawIdentRefsByFn };
  });
}

async function collectAstSourceFiles(rootDir: string, maxFiles: number): Promise<string[]> {
  const out: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    if (out.length >= maxFiles || !fsSync.existsSync(dir)) return;
    const entries = await fs.readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (out.length >= maxFiles) break;
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        await walk(path.join(dir, entry.name));
      } else if (detectAstLanguage(entry.name)) {
        out.push(path.join(dir, entry.name));
      }
    }
  };
  await walk(rootDir);
  return out;
}

export function rebuildTableIndexesAndStats(table: SymbolHashTable): void {
  const nameIndex: Record<string, string[]> = {};
  const addName = (name: string, hash: string) => {
    const arr = nameIndex[name] ?? [];
    if (!arr.includes(hash)) arr.push(hash);
    nameIndex[name] = arr;
  };

  let functions = 0;
  let variables = 0;
  let types = 0;
  let imports = 0;
  let callEdges = 0;

  for (const sym of Object.values(table.symbols)) {
    addName(sym.canonicalName, sym.hash);
    if (sym.originalName !== sym.canonicalName) {
      addName(sym.originalName, sym.hash);
    }
    if (sym.kind === 'function' || sym.kind === 'method') {
      functions++;
      callEdges += sym.callees.length;
    } else if (sym.kind === 'variable' || sym.kind === 'param' || sym.kind === 'field') {
      variables++;
    } else if (sym.kind === 'import') {
      imports++;
    } else {
      types++;
    }
  }

  table.nameIndex = nameIndex;
  table.stats = {
    totalSymbols: Object.keys(table.symbols).length,
    functions,
    variables,
    types,
    imports,
    callEdges,
  };
}

/**
 * Formats a compact, context-efficient symbol hash table for AI agents or CLI output.
 */
export function formatCompactSymbolTable(
  table: SymbolHashTable,
  options: {
    query?: string;
    kind?: SymbolKind | 'fn' | 'var' | 'type';
    language?: AstLanguage;
    limit?: number;
  } = {}
): string {
  const q = options.query?.trim().toLowerCase();
  const entries = Object.values(table.symbols).filter((s) => {
    if (options.language && s.language !== options.language) return false;
    if (options.kind) {
      if (options.kind === 'fn' && s.kind !== 'function' && s.kind !== 'method') return false;
      else if (options.kind === 'var' && s.kind !== 'variable' && s.kind !== 'param' && s.kind !== 'field') return false;
      else if (options.kind === 'type' && !['struct', 'class', 'enum', 'trait'].includes(s.kind)) return false;
      else if (!['fn', 'var', 'type'].includes(options.kind) && s.kind !== options.kind) return false;
    }
    if (q) {
      const hay = `${s.hash} ${s.canonicalName} ${s.originalName} ${s.filePath} ${s.signature} ${s.apiCalls.join(' ')} ${s.stringCues.join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  // Sort functions/methods first, then types, then globals/vars
  const kindRank = (k: SymbolKind) =>
    k === 'function' || k === 'method' ? 0 : ['struct', 'class', 'enum', 'trait'].includes(k) ? 1 : k === 'variable' || k === 'field' ? 2 : 3;
  entries.sort((a, b) => kindRank(a.kind) - kindRank(b.kind) || a.filePath.localeCompare(b.filePath) || a.startLine - b.startLine);

  const limited = entries.slice(0, options.limit ?? 150);
  const lines: string[] = [
    `# Symbol Hash Table (${table.stats.functions} fn, ${table.stats.variables} var, ${table.stats.types} type, ${table.stats.callEdges} call-edges | langs: ${table.languages.join(', ')})`,
    `HASH | KIND | NAME | LOC | CALLS/VARS/CUES`,
  ];

  for (const s of limited) {
    const renameTag = s.canonicalName !== s.originalName ? ` (was ${s.originalName})` : '';
    const loc = `${s.filePath}:${s.startLine}-${s.endLine}`;
    const extras: string[] = [];
    if (s.callees.length > 0) {
      const resolvedCalls = s.callees.slice(0, 6).map((c) => {
        const target = table.symbols[c];
        return target ? `${c}:${target.canonicalName}` : c;
      });
      extras.push(`calls=[${resolvedCalls.join(',')}${s.callees.length > 6 ? ',…' : ''}]`);
    }
    if (s.varRefs.length > 0) {
      const vars = s.varRefs.slice(0, 5).map((vh) => {
        const v = table.symbols[vh];
        return v ? `${vh}:${v.canonicalName}` : vh;
      });
      extras.push(`vars=[${vars.join(',')}${s.varRefs.length > 5 ? ',…' : ''}]`);
    }
    if (s.stringCues.length > 0) {
      extras.push(`str=[${s.stringCues.slice(0, 2).map((c) => `"${c}"`).join(',')}]`);
    }
    const rttiApis = s.apiCalls.filter((a) => a.startsWith('rtti:'));
    if (rttiApis.length > 0) {
      extras.push(`rtti=[${rttiApis.slice(0, 4).map((a) => a.slice(5)).join(',')}]`);
    }
    lines.push(`${s.hash} | ${s.kind} | ${s.canonicalName}${renameTag} | ${loc} | ${extras.join(' ')}`);
  }

  if (entries.length > limited.length) {
    lines.push(`... (${entries.length - limited.length} more symbols; filter with --query or --kind)`);
  }
  return lines.join('\n');
}

/**
 * Extracts a function's complete call-stack neighborhood (callers, depth-bounded callees,
 * owned params/locals, and referenced globals) from the Symbol Hash Table.
 */
export function getCallStackSlice(
  table: SymbolHashTable,
  fnHash: string,
  depth = 2
): CallStackSlice | null {
  const target = table.symbols[fnHash];
  if (!target) return null;

  const callers = target.callers
    .map((h) => table.symbols[h])
    .filter((s): s is SymbolEntry => Boolean(s));

  const calleeMap = new Map<string, SymbolEntry>();
  const externalApis = new Set<string>(target.apiCalls);

  const queue: Array<{ entry: SymbolEntry; d: number }> = [{ entry: target, d: 0 }];
  const visited = new Set<string>([target.hash]);

  while (queue.length > 0) {
    const { entry, d } = queue.shift()!;
    for (const c of entry.callees) {
      const child = table.symbols[c];
      if (child) {
        if (!calleeMap.has(child.hash) && child.hash !== target.hash) {
          calleeMap.set(child.hash, child);
        }
        if (d + 1 < depth && !visited.has(child.hash)) {
          visited.add(child.hash);
          queue.push({ entry: child, d: d + 1 });
        }
      } else {
        externalApis.add(c);
      }
    }
  }

  const ownedVariables = Object.values(table.symbols).filter(
    (s) => s.parentHash === target.hash && (s.kind === 'param' || s.kind === 'variable')
  );
  const ownedSet = new Set(ownedVariables.map((v) => v.hash));
  const referencedGlobals = target.varRefs
    .filter((vh) => !ownedSet.has(vh))
    .map((vh) => table.symbols[vh])
    .filter((s): s is SymbolEntry => Boolean(s));

  return {
    target,
    callers,
    callees: Array.from(calleeMap.values()),
    externalApis: Array.from(externalApis),
    ownedVariables,
    referencedGlobals,
  };
}

/**
 * Formats a compact, zero-bloat hash-table call-stack context packet for one function.
 */
export function formatCallStackContext(
  table: SymbolHashTable,
  fnHash: string,
  options: { depth?: number } = {}
): string {
  const slice = getCallStackSlice(table, fnHash, options.depth ?? 2);
  if (!slice) return `Symbol not found: ${fnHash}`;

  const lines: string[] = [
    `## Target: ${slice.target.hash} ${slice.target.canonicalName} (${slice.target.kind}, ${slice.target.language})`,
    `Location: ${slice.target.filePath}:${slice.target.startLine}-${slice.target.endLine}`,
    `Signature: ${slice.target.signature}`,
  ];

  if (slice.target.stringCues.length > 0) {
    lines.push(`String Cues: ${slice.target.stringCues.map((s) => `"${s}"`).join(', ')}`);
  }
  if (slice.externalApis.length > 0) {
    lines.push(`External APIs: ${slice.externalApis.slice(0, 15).join(', ')}`);
  }

  if (slice.ownedVariables.length > 0) {
    lines.push(`Variables & Params:`);
    for (const v of slice.ownedVariables.slice(0, 20)) {
      const was = v.canonicalName !== v.originalName ? ` (was ${v.originalName})` : '';
      lines.push(`  - ${v.hash} [${v.kind}] ${v.canonicalName}${was}: ${v.signature}`);
    }
  }

  if (slice.referencedGlobals.length > 0) {
    lines.push(`Shared Globals:`);
    for (const g of slice.referencedGlobals.slice(0, 12)) {
      const was = g.canonicalName !== g.originalName ? ` (was ${g.originalName})` : '';
      lines.push(`  - ${g.hash} [${g.kind}] ${g.canonicalName}${was} @ ${g.filePath}:${g.startLine}`);
    }
  }

  if (slice.callees.length > 0) {
    lines.push(`Resolved Callees (Call Stack):`);
    for (const c of slice.callees.slice(0, 15)) {
      const was = c.canonicalName !== c.originalName ? ` (was ${c.originalName})` : '';
      const cParams = Object.values(table.symbols)
        .filter((v) => v.parentHash === c.hash && v.kind === 'param')
        .map((p) => p.canonicalName)
        .join(', ');
      lines.push(`  -> ${c.hash} ${c.canonicalName}(${cParams})${was} @ ${c.filePath}:${c.startLine}`);
    }
  }

  if (slice.callers.length > 0) {
    lines.push(`Callers:`);
    for (const caller of slice.callers.slice(0, 10)) {
      lines.push(`  <- ${caller.hash} ${caller.canonicalName} @ ${caller.filePath}:${caller.startLine}`);
    }
  }

  return lines.join('\n');
}

/**
 * Expands ONLY the exact source code line range of a single symbol on demand.
 */
export async function expandSymbolSource(
  workspaceDir: string,
  table: SymbolHashTable,
  hash: string,
  maxLines = 120
): Promise<{ symbol: SymbolEntry; source: string; truncated: boolean } | null> {
  const symbol = table.symbols[hash];
  if (!symbol) return null;
  const resolvedRoot = path.resolve(workspaceDir);
  const absPath = path.resolve(resolvedRoot, symbol.filePath);
  if (!absPath.startsWith(resolvedRoot)) {
    throw new Error(`Path traversal blocked for symbol ${hash}`);
  }
  const content = await fs.readFile(absPath, 'utf8');
  const lines = content.split(/\r?\n/);
  const startIdx = Math.max(0, symbol.startLine - 1);
  const endIdx = Math.min(lines.length, symbol.endLine);
  const slice = lines.slice(startIdx, Math.min(endIdx, startIdx + maxLines));
  return {
    symbol,
    source: slice.map((l, idx) => `${startIdx + idx + 1}: ${l}`).join('\n'),
    truncated: endIdx - startIdx > maxLines,
  };
}

export async function saveWorkspaceSymbolTable(
  workspaceDir: string,
  table: SymbolHashTable
): Promise<{ jsonPath: string; markdownPath: string }> {
  const resolvedRoot = path.resolve(workspaceDir);
  const metaDir = path.join(resolvedRoot, '.autoreverse');
  await fs.mkdir(metaDir, { recursive: true });

  rebuildTableIndexesAndStats(table);

  const jsonPath = path.join(metaDir, 'symbol-table.json');
  const markdownPath = path.join(metaDir, 'SYMBOL_MAP.md');

  await fs.writeFile(jsonPath, JSON.stringify(table, null, 2), 'utf8');
  await fs.writeFile(
    markdownPath,
    formatCompactSymbolTable(table, { limit: 300 }) + '\n',
    'utf8'
  );

  // Persist into SQLite WorkspaceIndexDb (`symbols` + `symbol_edges`)
  const indexDb = new WorkspaceIndexDb(resolvedRoot);
  const symRows = Object.values(table.symbols);
  const edges: Array<{ fromHash: string; toRef: string; edgeKind: 'calls' | 'uses_var' }> = [];
  for (const s of symRows) {
    for (const c of s.callees) {
      edges.push({ fromHash: s.hash, toRef: c, edgeKind: 'calls' });
    }
    for (const v of s.varRefs) {
      edges.push({ fromHash: s.hash, toRef: v, edgeKind: 'uses_var' });
    }
  }
  indexDb.replaceSymbolIndex(symRows, edges);

  return { jsonPath, markdownPath };
}

export async function loadWorkspaceSymbolTable(
  workspaceDir: string
): Promise<SymbolHashTable | null> {
  const jsonPath = path.join(path.resolve(workspaceDir), '.autoreverse', 'symbol-table.json');
  if (!fsSync.existsSync(jsonPath)) return null;
  try {
    return JSON.parse(await fs.readFile(jsonPath, 'utf8')) as SymbolHashTable;
  } catch {
    return null;
  }
}

export async function buildWorkspaceSymbolTable(
  workspaceDir: string,
  options: {
    maxFiles?: number;
    maxFileBytes?: number;
    persist?: boolean;
    callbackUrl?: string;
    signal?: AbortSignal;
    onLog?: (line: string) => void;
  } = {}
): Promise<SymbolHashTable> {
  const resolvedRoot = path.resolve(workspaceDir);
  const maxFiles = options.maxFiles ?? 400;
  const maxFileBytes = options.maxFileBytes ?? 2 * 1024 * 1024;
  const log = options.onLog ?? (() => {});

  const files = await collectAstSourceFiles(resolvedRoot, maxFiles);
  const symbols: Record<string, SymbolEntry> = {};
  const languagesSet = new Set<AstLanguage>();
  const allRawCalls = new Map<string, string[]>();
  const allRawIdentRefs = new Map<string, Set<string>>();

  let filesParsed = 0;
  let totalSourceBytes = 0;

  for (const absPath of files) {
    if (options.signal?.aborted) break;
    const lang = detectAstLanguage(absPath);
    if (!lang) continue;

    const stat = await fs.stat(absPath);
    if (stat.size === 0 || stat.size > maxFileBytes) continue;

    const relPath = path.relative(resolvedRoot, absPath).replace(/\\/g, '/');
    const source = await fs.readFile(absPath, 'utf8');
    totalSourceBytes += Buffer.byteLength(source, 'utf8');

    try {
      const parsed = await extractSymbolsFromSource(source, relPath, lang);
      languagesSet.add(lang);
      filesParsed++;
      for (const s of parsed.symbols) {
        symbols[s.hash] = s;
      }
      for (const [k, v] of parsed.rawCallsByFn) {
        allRawCalls.set(k, v);
      }
      for (const [k, v] of parsed.rawIdentRefsByFn) {
        allRawIdentRefs.set(k, v);
      }
    } catch (err) {
      log(`[AST] Warning: skipped ${relPath} (${err instanceof Error ? err.message : String(err)})`);
    }
  }

  // Build quick lookup tables for cross-file call-graph & global variable resolution
  const fnByName = new Map<string, string[]>();
  const globalVarByName = new Map<string, string>();
  const ownedVarsByFn = new Map<string, string[]>();

  for (const s of Object.values(symbols)) {
    if (s.kind === 'function' || s.kind === 'method') {
      const list = fnByName.get(s.originalName) ?? [];
      list.push(s.hash);
      fnByName.set(s.originalName, list);
    } else if (s.kind === 'variable' || s.kind === 'param' || s.kind === 'field') {
      if (s.parentHash && symbols[s.parentHash] && (symbols[s.parentHash].kind === 'function' || symbols[s.parentHash].kind === 'method')) {
        const list = ownedVarsByFn.get(s.parentHash) ?? [];
        list.push(s.hash);
        ownedVarsByFn.set(s.parentHash, list);
      } else if (!globalVarByName.has(s.originalName)) {
        globalVarByName.set(s.originalName, s.hash);
      }
    }
  }

  // Resolve call edges (callees + callers) and variable refs
  for (const [fnHash, rawCalls] of allRawCalls) {
    const fnEntry = symbols[fnHash];
    if (!fnEntry) continue;
    const calleeSet = new Set<string>();
    for (const calleeName of rawCalls) {
      const matches = fnByName.get(calleeName);
      if (matches && matches.length > 0) {
        // Prefer same-file match if overloaded/duplicated
        const preferred =
          matches.find((h) => symbols[h]?.filePath === fnEntry.filePath) ?? matches[0];
        if (preferred !== fnHash) {
          calleeSet.add(preferred);
          const calleeEntry = symbols[preferred];
          if (calleeEntry && !calleeEntry.callers.includes(fnHash)) {
            calleeEntry.callers.push(fnHash);
          }
        }
      } else {
        calleeSet.add(calleeName);
      }
    }
    fnEntry.callees = Array.from(calleeSet);

    const varRefSet = new Set<string>(ownedVarsByFn.get(fnHash) ?? []);
    const identRefs = allRawIdentRefs.get(fnHash);
    if (identRefs) {
      for (const ident of identRefs) {
        const gHash = globalVarByName.get(ident);
        if (gHash) varRefSet.add(gHash);
      }
    }
    fnEntry.varRefs = Array.from(varRefSet);
  }

  const table: SymbolHashTable = {
    version: 1,
    workspaceDir: resolvedRoot,
    createdAt: new Date().toISOString(),
    languages: Array.from(languagesSet).sort(),
    filesParsed,
    totalSourceBytes,
    symbols,
    nameIndex: {},
    stats: {
      totalSymbols: 0,
      functions: 0,
      variables: 0,
      types: 0,
      imports: 0,
      callEdges: 0,
    },
  };
  rebuildTableIndexesAndStats(table);

  if (options.persist !== false) {
    await saveWorkspaceSymbolTable(resolvedRoot, table);
  }

  await emitPipelineCallback(
    'ast:symbol_table_built',
    {
      stage: 'ast_symbol_table_built',
      workspaceDir: resolvedRoot,
      languages: table.languages,
      filesParsed: table.filesParsed,
      totalSymbols: table.stats.totalSymbols,
      functions: table.stats.functions,
      variables: table.stats.variables,
      types: table.stats.types,
      callEdges: table.stats.callEdges,
    },
    { callbackUrl: options.callbackUrl }
  );

  return table;
}
