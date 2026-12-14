// The checks Worker's entry: the interpreter is compiled once per isolate from the bundled module.
import wasm from "./vendor/micropython.wasm";
import { handleRequest } from "./service.js";

export default {
  fetch: (request, env, ctx) => handleRequest(request, env, wasm, ctx),
};
