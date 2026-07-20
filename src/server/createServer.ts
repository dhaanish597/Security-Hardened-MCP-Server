import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { register } from '../tools/registry.js';
import { echoTool } from '../tools/echo.js';
import { getTimeTool } from '../tools/getTime.js';
import { hashTextTool } from '../tools/hashText.js';
import { uuidGenerateTool } from '../tools/uuidGenerate.js';
import { jsonValidateTool } from '../tools/jsonValidate.js';

const SERVER_NAME = 'security-hardened-mcp-server';
const SERVER_VERSION = '0.1.0';

/** Builds a fresh McpServer with every tool registered. One instance per session. */
export function createServer(): McpServer {
  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });
  register(server, echoTool);
  register(server, getTimeTool);
  register(server, hashTextTool);
  register(server, uuidGenerateTool);
  register(server, jsonValidateTool);
  return server;
}
