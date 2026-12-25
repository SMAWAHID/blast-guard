import { cmdGuard } from './command';

// A reader that stops early (`blast-guard check ... | head -1`) closes the pipe under us. Node then
// throws EPIPE, which would replace the verdict's exit code with 1. The verdict is already decided,
// so a closed reader is not an error: keep the exit code and stop writing.
process.stdout.on('error', (e: NodeJS.ErrnoException) => {
  if (e.code === 'EPIPE') return;
  throw e;
});

process.exitCode = await cmdGuard(process.argv.slice(2));
