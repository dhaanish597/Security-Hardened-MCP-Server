import type { Server } from 'node:http';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createServer } from './createServer.js';
import { createHttpApp } from './httpApp.js';
import { logger } from '../obs/logger.js';

/** stdio mode: JSON-RPC over stdin/stdout. Logs go to stderr (see logger.ts). */
export async function runStdio(): Promise<void> {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  logger.info('stdio transport connected');
}

/** http mode: Streamable HTTP on the given port. Resolves once listening. */
export async function runHttp(port: number): Promise<Server> {
  const app = createHttpApp();
  return await new Promise<Server>((resolve) => {
    const httpServer = app.listen(port, () => {
      logger.info({ port }, 'http transport listening');
      resolve(httpServer);
    });
  });
}
