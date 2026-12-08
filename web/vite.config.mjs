import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

const root = path.dirname(fileURLToPath(import.meta.url));
const backend = process.env.OSINT_BACKEND || "http://127.0.0.1:3001";

export default defineConfig({
  root,
  plugins: [preact()],
  build: {
    outDir: path.resolve(root, "../public"),
    emptyOutDir: true,
    target: "es2020",
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": { target: backend },
      "/health": backend,
    },
  },
});
