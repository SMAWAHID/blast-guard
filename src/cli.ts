import { cmdGuard } from './command';

process.exitCode = await cmdGuard(process.argv.slice(2));
