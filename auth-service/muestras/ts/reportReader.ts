import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function readReport(reportName: string): Promise<string> {
  const reportPath = join(process.cwd(), 'reports', reportName);
  return readFile(reportPath, 'utf8');
}
