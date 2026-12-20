import { checkLegalConsistency } from './checker';
import { loadLegalSource } from './source';

function main(): void {
  try {
    const source = loadLegalSource(process.env);
    const result = checkLegalConsistency(source, { rootDir: process.cwd() });
    if (!result.ok) {
      console.error('Legal consistency check failed:');
      for (const error of result.errors) console.error(`  - ${error}`);
      process.exit(1);
    }
    console.log(
      `Legal consistency check passed: ${result.documentCount} documents (${source.version}), ${source.processors.length} processors, ${source.retention.length} retention entries, ${source.cookies.length} cookies, ${source.pricing.packs.length} packs.`,
    );
  } catch (error) {
    console.error('Legal consistency check could not run:');
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}

main();
