// poll.js - ask GET /scans/{id} every 2 seconds until the scan is done or failed. Plain JavaScript (testable).
//
//   const scan = await pollScan(api.getScan, id, { onUpdate, signal })
//
// - resolves with the last scan (status "done" or "failed"); a failed scan is a normal result, not an exception
// - stops quietly (resolves null) when `signal` is aborted, e.g. the user left the page
// - a lost connection is retried up to `maxNetworkErrors` times in a row before it is thrown
// - any other error (401 logs the user out, 404, ...) is thrown at once
import { isFinished } from "./findings.js";

const wait = (ms, signal) =>
  new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    if (signal) signal.addEventListener("abort", () => { clearTimeout(timer); resolve(); }, { once: true });
  });

export async function pollScan(getScan, scanId, { intervalMs = 2000, onUpdate = () => {}, signal = null, maxNetworkErrors = 3, sleep = wait } = {}) {
  let networkErrors = 0;
  while (!(signal && signal.aborted)) {
    try {
      const scan = await getScan(scanId);
      networkErrors = 0;
      if (signal && signal.aborted) return null;
      onUpdate(scan);
      if (isFinished(scan)) return scan;
    } catch (err) {
      if (err && err.status === 0 && ++networkErrors <= maxNetworkErrors) {
        await sleep(intervalMs, signal);
        continue;
      }
      throw err;
    }
    await sleep(intervalMs, signal);
  }
  return null;
}


// Same loop for a migration (queued -> applying -> testing -> rescanning -> done | rolled_back | failed).
import { isMigrationFinished } from "./migrate.js";

export async function pollMigration(getMigration, migrationId, { intervalMs = 2000, onUpdate = () => {}, signal = null, maxNetworkErrors = 3, sleep = wait } = {}) {
  let networkErrors = 0;
  while (!(signal && signal.aborted)) {
    try {
      const migration = await getMigration(migrationId);
      networkErrors = 0;
      if (signal && signal.aborted) return null;
      onUpdate(migration);
      if (isMigrationFinished(migration)) return migration;
    } catch (err) {
      if (err && err.status === 0 && ++networkErrors <= maxNetworkErrors) {
        await sleep(intervalMs, signal);
        continue;
      }
      throw err;
    }
    await sleep(intervalMs, signal);
  }
  return null;
}
