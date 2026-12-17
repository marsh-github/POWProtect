"use strict";

importScripts("/assets/scripts/wasm_exec.js");

self.onmessage = async function (event) {
  try {
    const message = event.data && event.data.challenge ? event.data : {
      challenge: event.data,
      lane: 0,
      lanes: 1
    };
    
    const go = new Go();
    let result;

    if (message.solverModule instanceof WebAssembly.Module) {
      result = {
        instance: await WebAssembly.instantiate(message.solverModule, go.importObject)
      };
    } else {
      const response = await fetch("/assets/wasm/pow-solver.wasm", {
        cache: "no-store"
      });
      
      if (!response.ok) {
        throw new Error("The PoW solver is unavailable.");
      }

      if (WebAssembly.instantiateStreaming) {
        result = await WebAssembly.instantiateStreaming(response, go.importObject);
      } else {
        const bytes = await response.arrayBuffer();
        result = await WebAssembly.instantiate(bytes, go.importObject);
      }
    }

    go.run(result.instance).catch(function (error) {
      self.postMessage({
        error: error instanceof Error ? error.message : "The PoW solver failed."
      });
    });

    if (typeof self.powSolve !== "function") {
      throw new Error("The PoW solver did not initialize.");
    }
    
    const nonce = await self.powSolve(
      message.challenge,
      function (output) {
        self.postMessage({ output: output });
      },
      message.lane,
      message.lanes
    );

    self.postMessage({
      nonce: nonce
    });
  } catch (error) {
    self.postMessage({
      error: error instanceof Error ? error.message : "The PoW solver failed."
    });
  }
};
