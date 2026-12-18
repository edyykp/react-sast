// Recursive-descent evaluator for + - * / and parentheses. Replaces eval() on user input.
export function evaluate(expression: string): number {
  const tokens = expression.match(/\d+(?:\.\d+)?|[-+*/()]|\S/g) ?? [];
  let pos = 0;

  const peek = () => tokens[pos];
  const next = () => tokens[pos++];

  function primary(): number {
    const token = next();
    if (token === undefined) throw new Error('unexpected end of expression');
    if (token === '(') {
      const value = additive();
      if (next() !== ')') throw new Error('missing closing parenthesis');
      return value;
    }
    if (token === '-') return -primary();
    if (token === '+') return primary();
    if (/^\d/.test(token)) return Number(token);
    throw new Error(`unexpected token "${token}"`);
  }

  function multiplicative(): number {
    let value = primary();
    while (peek() === '*' || peek() === '/') {
      const op = next();
      const right = primary();
      value = op === '*' ? value * right : value / right;
    }
    return value;
  }

  function additive(): number {
    let value = multiplicative();
    while (peek() === '+' || peek() === '-') {
      const op = next();
      const right = multiplicative();
      value = op === '+' ? value + right : value - right;
    }
    return value;
  }

  const result = additive();
  if (pos < tokens.length) throw new Error(`unexpected token "${tokens[pos]}"`);
  return result;
}
