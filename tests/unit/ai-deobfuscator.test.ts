import { describe, expect, it } from 'vitest';
import {
  detectObfuscatedSymbolsInJava,
  extractJsonFromLlmText,
  isValidJavaIdentifier,
  replaceJavaIdentifierTokens,
  validateRenameProposals,
} from '../../src/core/ai/deobfuscator.js';

describe('AiDeobfuscator unit tests', () => {
  it('validates Java identifiers and rejects reserved keywords', () => {
    expect(isValidJavaIdentifier('InvoiceCalculator')).toBe(true);
    expect(isValidJavaIdentifier('computeTotal')).toBe(true);
    expect(isValidJavaIdentifier('class')).toBe(false);
    expect(isValidJavaIdentifier('return')).toBe(false);
    expect(isValidJavaIdentifier('123bad')).toBe(false);
    expect(isValidJavaIdentifier('has space')).toBe(false);
  });

  it('detects obfuscated short class/method/field symbols and ignores clean classes', () => {
    const obfSrc = `package com.demo;
public class a {
    private final int b;
    public a(int p1) { this.b = p1; }
    public int a(int p1) { return this.b + p1; }
    public String b(int p1) { return "a=" + a(p1); }
}`;
    const candidate = detectObfuscatedSymbolsInJava(
      obfSrc,
      '/proj/app/src/main/java/com/demo/a.java',
      'app/src/main/java/com/demo/a.java'
    );
    expect(candidate).not.toBeNull();
    expect(candidate!.symbols.map((s) => `${s.kind}:${s.name}`)).toEqual([
      'class:a',
      'field:b',
      'method:a',
      'method:b',
    ]);

    const cleanSrc = `package com.demo;
public class MainActivity {
    private int count;
    public int computeTotal() { return count; }
}`;
    expect(
      detectObfuscatedSymbolsInJava(cleanSrc, '/proj/MainActivity.java', 'MainActivity.java')
    ).toBeNull();
  });

  it('extracts JSON from fenced, plain, and token-truncated LLM responses', () => {
    const fenced = 'Here you go:\n```json\n{"renames":[{"kind":"class","originalName":"a","suggestedName":"Invoice"}]}\n```';
    expect(extractJsonFromLlmText(fenced)).toEqual({
      renames: [{ kind: 'class', originalName: 'a', suggestedName: 'Invoice' }],
    });

    const truncated =
      '{"renames":[{"kind":"class","originalName":"a","suggestedName":"Invoice"},{"kind":"method","originalName":"b","suggestedName":"getTotal"},{"kind":"field","originalName":"c","sugge';
    expect(extractJsonFromLlmText(truncated)).toEqual({
      renames: [
        { kind: 'class', originalName: 'a', suggestedName: 'Invoice' },
        { kind: 'method', originalName: 'b', suggestedName: 'getTotal' },
      ],
    });
  });

  it('rejects keywords, wrong casing, duplicates, and existing identifier collisions', () => {
    const src = 'package com.demo;\npublic class a { private int b; public int existingMethod() { return b; } }';
    const candidate = detectObfuscatedSymbolsInJava(src, '/a.java', 'a.java')!;

    const { accepted, rejected } = validateRenameProposals(
      [
        { kind: 'class', originalName: 'a', suggestedName: 'Invoice' },
        { kind: 'field', originalName: 'b', suggestedName: 'return' }, // keyword
        { kind: 'field', originalName: 'b', suggestedName: 'WrongCase' }, // not camelCase
        { kind: 'field', originalName: 'b', suggestedName: 'existingMethod' }, // collision
        { kind: 'field', originalName: 'b', suggestedName: 'subtotalAmount' }, // valid!
      ],
      candidate,
      src
    );

    expect(accepted.map((p) => `${p.kind}:${p.originalName}->${p.suggestedName}`)).toEqual([
      'class:a->Invoice',
      'field:b->subtotalAmount',
    ]);
    expect(rejected).toHaveLength(3);
  });

  it('preserves string literals and comments during identifier token replacement', () => {
    const src = `String msg = "a should stay a"; // a in comment\nint x = a + 1; /* a block */`;
    const out = replaceJavaIdentifierTokens(src, (ident) =>
      ident === 'a' ? 'subtotal' : undefined
    );
    expect(out).toBe(
      `String msg = "a should stay a"; // a in comment\nint x = subtotal + 1; /* a block */`
    );
  });
});
