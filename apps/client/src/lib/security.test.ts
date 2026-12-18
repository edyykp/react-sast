import { describe, expect, it } from 'vitest';
import { evaluate } from './calc';
import { safeHref, sameOriginTarget } from './url';

const ORIGIN = 'https://app.example.com';

describe('evaluate', () => {
  it('handles precedence, parentheses and unary signs', () => {
    expect(evaluate('1 + 2 * 3')).toBe(7);
    expect(evaluate('(1 + 2) * 3')).toBe(9);
    expect(evaluate('-4 + 10 / 4')).toBe(-1.5);
  });

  it('rejects anything that is not arithmetic instead of executing it', () => {
    for (const input of ['alert(1)', 'process.exit()', '1 + a', '(1 + 2', '1 2', '']) {
      expect(() => evaluate(input)).toThrow();
    }
  });
});

describe('safeHref', () => {
  it('allows http(s) and resolves relative URLs', () => {
    expect(safeHref('https://example.com/a', ORIGIN)).toBe('https://example.com/a');
    expect(safeHref('/profile', ORIGIN)).toBe(`${ORIGIN}/profile`);
  });

  it('blocks script-capable schemes', () => {
    expect(safeHref('javascript:alert(1)', ORIGIN)).toBeUndefined();
    expect(safeHref('JaVaScRiPt:alert(1)', ORIGIN)).toBeUndefined();
    expect(safeHref('data:text/html,<script>1</script>', ORIGIN)).toBeUndefined();
  });
});

describe('sameOriginTarget', () => {
  it('keeps same-origin paths and rejects other origins, including protocol-relative URLs', () => {
    expect(sameOriginTarget('/dashboard?x=1#top', ORIGIN)).toBe('/dashboard?x=1#top');
    expect(sameOriginTarget('https://evil.example/', ORIGIN)).toBeUndefined();
    expect(sameOriginTarget('//evil.example/', ORIGIN)).toBeUndefined();
    expect(sameOriginTarget('javascript:alert(1)', ORIGIN)).toBeUndefined();
  });
});
