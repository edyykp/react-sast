// Security-only ESLint configuration (no stylistic rules) so results can be compared
// fairly with the other SAST tools.
import tseslint from 'typescript-eslint';
import security from 'eslint-plugin-security';
import react from 'eslint-plugin-react';
import noUnsanitized from 'eslint-plugin-no-unsanitized';

const securityRules = Object.fromEntries(
  Object.keys(security.configs.recommended.rules).map((rule) => [rule, 'error']),
);

export default [
  { ignores: ['**/node_modules/**', '**/dist/**', '**/public-files/**'] },
  {
    files: ['apps/**/*.{ts,tsx,js,jsx}'],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    plugins: {
      security,
      react,
      'no-unsanitized': noUnsanitized,
    },
    settings: { react: { version: 'detect' } },
    rules: {
      ...securityRules,
      'react/no-danger': 'error',
      'react/jsx-no-script-url': 'error',
      'react/jsx-no-target-blank': 'error',
      'no-unsanitized/method': 'error',
      'no-unsanitized/property': 'error',
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
    },
  },
];
