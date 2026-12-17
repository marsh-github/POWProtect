(function () {
  "use strict";

  const mount = document.querySelector(".page-shell");
  const status = document.getElementById("pow-status");
  const output = document.getElementById("pow-console");
  if (!mount || !status || !output) {
    return;
  }

  const maximumConsoleLines = 2000;
  const consoleLines = [];
  let pendingOutput = "";
  let outputScheduled = false;

  function appendOutput(batch) {
    pendingOutput += batch;
    if (outputScheduled) {
      return;
    }

    outputScheduled = true;
    window.requestAnimationFrame(function () {
      outputScheduled = false;
      const lines = pendingOutput.trimEnd().split("\n");
      pendingOutput = "";

      for (const line of lines) {
        if (!line) {
          continue;
        }

        consoleLines.push(line);

        if (consoleLines.length > maximumConsoleLines) {
          consoleLines.shift();
        }
      }
      output.textContent = consoleLines.join("\n");
      output.scrollTop = output.scrollHeight;
    });
  }

  function setStatus(message) {
    const ellipsis = message.endsWith("...");
    status.textContent = ellipsis ? message.slice(0, -3) : message;
    if (!ellipsis) {
      return;
    }

    const dots = document.createElement("span");
    dots.className = "status-ellipsis";
    dots.setAttribute("aria-hidden", "true");
    
    for (let index = 0; index < 3; index += 1) {
      const dot = document.createElement("span");
      dot.textContent = ".";
      dots.appendChild(dot);
    }

    status.appendChild(dots);
  }

  setStatus(status.textContent);

  let challenge = window.POW_CHALLENGE;
  if (!challenge && mount.dataset.challenge) {
    try {
      challenge = JSON.parse(mount.dataset.challenge);
    } catch (error) {
      setStatus("Invalid PoW challenge.");
      return;
    }
  }

  async function loadChallenge() {
    if (challenge) {
      return challenge;
    }

    const response = await fetch("/pow/challenge", {
      cache: "no-store"
    });

    if (!response.ok) {
      throw new Error("The PoW challenge could not be issued.");
    }

    return response.json();
  }

  async function loadSolverModule() {
    const response = await fetch("/assets/wasm/pow-solver.wasm", {
      cache: "no-store"
    });

    if (!response.ok) {
      throw new Error("The PoW solver is unavailable.");
    }

    return WebAssembly.compile(await response.arrayBuffer());
  }

  function solverWorkerCount(currentChallenge) {
    const concurrency = Number(navigator.hardwareConcurrency);
    if (!Number.isFinite(concurrency) || concurrency < 2) {
      return 1;
    }

    const deviceMemory = Number(navigator.deviceMemory);
    const memoryBudgetMiB = Number.isFinite(deviceMemory) && deviceMemory > 0 ? Math.min(256, Math.max(64, deviceMemory * 256)) : 128;
    const memoryPerWorkerKiB = Number(currentChallenge.memory_kib);
    const workersForMemory = Number.isFinite(memoryPerWorkerKiB) && memoryPerWorkerKiB > 0 ? Math.max(1, Math.floor(memoryBudgetMiB * 1024 / memoryPerWorkerKiB)) : 1;
    return Math.max(1, Math.min(4, Math.floor(concurrency), workersForMemory));
  }

  async function solveInWorker(currentChallenge) {
    if (typeof Worker !== "function") {
      throw new Error("This browser does not support background verification.");
    }

    const workerCount = solverWorkerCount(currentChallenge);
    setStatus("Solving PoW with " + workerCount + " worker" + (workerCount === 1 ? "" : "s") + "...");
    const solverModule = await loadSolverModule();

    return new Promise(function (resolve, reject) {
      const workers = [];
      let settled = false;
      function stopWorkers() {
        for (const worker of workers) {
          worker.terminate();
        }
      }

      function fail(error) {
        if (settled) {
          return;
        }

        settled = true;
        stopWorkers();
        reject(error);
      }

      try {
        for (let lane = 0; lane < workerCount; lane += 1) {
          const worker = new Worker("/assets/scripts/solver-worker.js");
          workers.push(worker);
          worker.addEventListener("message", function (event) {
            if (event.data && typeof event.data.output === "string") {
              appendOutput(event.data.output);
              return;
            }

            if (settled) {
              return;
            }

            if (event.data && typeof event.data.error === "string") {
              fail(new Error(event.data.error));
              return;
            }

            if (!event.data || typeof event.data.nonce !== "string") {
              return;
            }

            settled = true;
            stopWorkers();
            resolve(event.data.nonce);
          });

          worker.addEventListener("error", function () {
            fail(new Error("The background PoW solver failed."));
          }, { once: true });

          worker.postMessage({
            challenge: currentChallenge,
            lane: lane,
            lanes: workerCount,
            solverModule: solverModule
          });
        }
      } catch (error) {
        fail(error instanceof Error ? error : new Error("The background PoW solver failed."));
      }
    });
  }

  (async function () {
    try {
      setStatus("Loading verification...");
      challenge = await loadChallenge();

      setStatus("Solving PoW...");

      const nonce = await solveInWorker(challenge);
      setStatus("Submitting proof...");

      const verification = await fetch("/pow/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          challenge: challenge,
          nonce: nonce
        }),
        cache: "no-store"
      });

      if (!verification.ok) {
        const detail = (await verification.text()).trim();
        throw new Error(detail || "PoW proof was rejected.");
      }

      setStatus("Verification complete.");

      window.dispatchEvent(new CustomEvent("pow-solution", {
        detail: {
          nonce: nonce,
          challenge: challenge
        }
      }));

      window.location.reload();
    } catch (error) {
      setStatus(error instanceof Error ? error.message : "Verification failed.");
    }
  })();
})();
