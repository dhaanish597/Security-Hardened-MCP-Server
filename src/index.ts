import { runHttp, runStdio } from './server/transports.js';
import { logger } from './obs/logger.js';

const MODE = process.env.MODE ?? 'http';
const PORT = Number.parseInt(process.env.PORT ?? '3000', 10);

async function main(): Promise<void> {
  if (MODE === 'stdio') {
    await runStdio();
  } else if (MODE === 'http') {
    await runHttp(PORT);
  } else {
    logger.error({ mode: MODE }, 'unknown MODE (expected "stdio" or "http")');
    process.exit(1);
  }
}

main().catch((err: unknown) => {
  logger.error({ err }, 'fatal startup error');
  process.exit(1);
});
