# Browserless + Playwright example

Minimal Playwright workflow that connects to a managed Browserless browser
over CDP. Watchman itself does not depend on this example; it only shows how to
point an existing Playwright workflow at a remote browser.

## Setup

1. Create a Browserless account and copy the API token from the
   [Browserless dashboard](https://browserless.io/account/).
2. Install the example dependency:

   ```bash
   cd examples/browserless
   npm ci
   ```

3. Copy the placeholder env file and set your token:

   ```bash
   cp .env.example .env
   # Edit .env and set BROWSERLESS_TOKEN=<your token>
   ```

   `.env` is git-ignored. Do not commit real tokens.

4. Run the example against the public page `https://www.example.com/`:

   ```bash
   npm start
   ```

   Expected output:

   ```text
   The page's title is: Example Domain
   ```

## How it works

- `index.mjs` reads `BROWSERLESS_TOKEN` from the environment.
- It connects to `wss://production-sfo.browserless.io` with
  `chromium.connectOverCDP()` from `playwright-core`.
- The rest of the Playwright code runs unchanged against the remote browser.
- To use the Europe region, change the host to the endpoint listed in the
  [Browserless connection docs](https://docs.browserless.io/baas/connection-url-patterns).
