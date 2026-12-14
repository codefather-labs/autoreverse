export function detectEditorLanguage(relativePath: string): string {
  const lower = relativePath.toLowerCase();
  if (lower.endsWith('.java')) return 'java';
  if (lower.endsWith('.kt') || lower.endsWith('.kts')) return 'kotlin';
  if (lower.endsWith('.xml')) return 'xml';
  if (lower.endsWith('.c') || lower.endsWith('.h')) return 'c';
  if (lower.endsWith('.cpp') || lower.endsWith('.hpp') || lower.endsWith('.cc')) return 'cpp';
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.gradle')) return 'groovy';
  if (lower.endsWith('.properties') || lower.endsWith('.yml') || lower.endsWith('.yaml')) return 'yaml';
  if (lower.endsWith('.md')) return 'markdown';
  if (lower.endsWith('.txt') && lower.includes('cmakelists')) return 'cmake';
  return 'plaintext';
}
