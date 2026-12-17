// Preload for node (node --import tools/node_cap_threads.mjs ...): development tooling, not part of the library.
//
// WHY: ffjavascript (used by snarkjs) starts min(os.cpus().length, 64) worker threads. On this shared 72-CPU machine
// (two busy qemu VMs; see ENVIRONMENT.md T8) that would take over the host, so we make os.cpus() report a small
// fixed number. Override with the environment variable AZPR_MAX_WORKER_THREADS.
import os from "node:os";

const maximum_worker_threads_for_proving = Number(process.env.AZPR_MAX_WORKER_THREADS || "6");
os.cpus = () => {
  return new Array(maximum_worker_threads_for_proving).fill({ model: "capped", speed: 0, times: {} });
};
