import { describe, expect, it } from 'vitest';
import {
  compareBehaviorOutputs,
  computeTokenSimilarityPct,
  computeXmlSimilarityPct,
  extractJavaSymbols,
  extractJniFunctionNamesFromC,
  tokenizeJava,
} from '../../src/core/benchmark/fidelity.js';

describe('FidelityEvaluator unit tests', () => {
  it('computes high normalized token similarity ignoring comments, whitespace, imports, and this.', () => {
    const orig = `package com.demo;
import java.util.List;
// Comment
public class Calc {
    private int total;
    public int add(int x) {
        total = total + x;
        return total;
    }
}`;
    const rev = `package com.demo;
public class Calc {
    private int total;
    public int add(int x) {
        this.total = this.total + x;
        return this.total;
    }
}`;
    const sim = computeTokenSimilarityPct(tokenizeJava(orig), tokenizeJava(rev));
    expect(sim).toBe(100);
  });

  it('extracts Java classes and methods accurately', () => {
    const src = `public class Foo {
      public enum Mode { A, B }
      public Foo() {}
      public int compute(int x) { return x; }
      private static String helper() { return ""; }
    }`;
    const syms = extractJavaSymbols(src);
    expect(syms.classes).toEqual(['Foo', 'Mode']);
    expect(syms.methods).toEqual(['compute', 'helper']);
  });

  it('canonicalizes XML ignoring dip/dp and hex color casing differences', () => {
    const orig = `<?xml version="1.0" encoding="utf-8"?>
<resources>
  <color name="accent">#FF2563EB</color>
  <dimen name="pad">16dp</dimen>
</resources>`;
    const rev = `<?xml version="1.0" encoding="utf-8"?>
<resources>
  <dimen name="pad">16.0dip</dimen>
  <color name="accent">#ff2563eb</color>
</resources>`;
    expect(computeXmlSimilarityPct(orig, rev)).toBe(100);
  });

  it('extracts JNI function names from C and compares behavioral outputs line-by-line', () => {
    const cCode = `uint Java_com_demo_Bridge_sum(int a) { return a; }\nint Java_com_demo_Bridge_mul(int a) { return a; }`;
    expect(extractJniFunctionNamesFromC(cCode)).toEqual([
      'Java_com_demo_Bridge_mul',
      'Java_com_demo_Bridge_sum',
    ]);

    expect(compareBehaviorOutputs('a=1\nb=2\n', 'a=1\nb=2')).toMatchObject({
      passed: true,
      matchedLines: 2,
      totalLines: 2,
    });
    const mismatch = compareBehaviorOutputs('a=1\nb=2\n', 'a=1\nb=3\n');
    expect(mismatch.passed).toBe(false);
    expect(mismatch.matchedLines).toBe(1);
    expect(mismatch.diff).toContain('-b=2');
    expect(mismatch.diff).toContain('+b=3');
  });
});
