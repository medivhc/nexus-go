import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// base './' keeps asset URLs relative, so the built files work mounted
// at any path (daemon serves them under /ui/ via go:embed, or at /).
export default defineConfig({
  base: "./",
  plugins: [react(), tailwindcss()],
  server: { port: 5173 },
  preview: { port: 4173, strictPort: true },
});
