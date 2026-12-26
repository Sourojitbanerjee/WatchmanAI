import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  css: {
    modules: {
      localsConvention: 'camelCaseOnly',
    },
  },
  build: {
    target: 'es2022',
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules/three')) return 'vendor-three';
          if (id.includes('node_modules/ogl')) return 'vendor-ogl';
          if (id.includes('node_modules/lottie-web')) return 'vendor-lottie';
          if (id.includes('node_modules/gsap') || id.includes('node_modules/lenis')) {
            return 'vendor-gsap';
          }
          if (id.includes('node_modules/motion')) return 'vendor-motion';
          return undefined;
        },
      },
    },
  },
});
