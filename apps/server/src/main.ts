import { loadServerConfigFromEnv } from './config.js';
import { createMolecularServer } from './server.js';

async function main(): Promise<void> {
  const config = loadServerConfigFromEnv();
  const server = await createMolecularServer({ config, logger: true });

  const address = await server.start();
  server.app.log.info(`Molecular helper server listening at ${address}`);
  if (server.adminAddress) {
    server.app.log.info(
      `Molecular Agency Admin listening at ${server.adminAddress}/admin (network-isolated)`,
    );
  }

  const shutdown = async () => {
    server.app.log.info('Shutting down Molecular helper server...');
    await server.close();
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

void main();
