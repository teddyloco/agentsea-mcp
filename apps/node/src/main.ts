import { type RunningServer, startNodeServer } from './server.js';

/** Process entry: start, log one line, and shut down gracefully on SIGTERM or SIGINT. */
async function main(): Promise<void> {
  let server: RunningServer;
  try {
    server = await startNodeServer(process.env);
  } catch (error) {
    // Configuration errors name the variable, never its value.
    console.error('agentsea-mcp failed to start:', error instanceof Error ? error.message : 'unknown error');
    process.exit(1);
  }
  console.log(JSON.stringify({ message: 'agentsea-mcp listening', url: server.url }));

  const shutdown = (signal: NodeJS.Signals) => {
    console.log(JSON.stringify({ message: 'agentsea-mcp shutting down', signal }));
    server.close().then(
      () => process.exit(0),
      (error: unknown) => {
        console.error('agentsea-mcp shutdown error:', error instanceof Error ? error.message : 'unknown error');
        process.exit(1);
      },
    );
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}

void main();
