export function selfTest(): number {
  // SAFE-02
  return eval('2 + 2') as number;
}
