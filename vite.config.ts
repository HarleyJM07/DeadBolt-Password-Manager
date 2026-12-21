import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The UI lives in ui/; Tauri serves ui/dist in release and this dev server
// (port fixed to match tauri.conf.json) in `tauri dev`.
export default defineConfig({
  root: "ui",
  plugins: [react()],
  clearScreen: false,
  server: { port: 5173, strictPort: true },
  test: { environment: "jsdom", setupFiles: ["src/test/setup.ts"] },
  build: { outDir: "dist", emptyOutDir: true, target: "es2022" },
});
