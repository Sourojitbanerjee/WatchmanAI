// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

import { chromium } from "playwright-core";

const TOKEN = process.env.BROWSERLESS_TOKEN;

function redact(text) {
  if (!TOKEN) return text;
  return text.split(TOKEN).join("[redacted]");
}

async function getPageTitle() {
  if (!TOKEN) {
    console.error("BROWSERLESS_TOKEN is not set. Copy .env.example to .env and add your token.");
    process.exit(1);
  }

  // Browserless US West endpoint. See docs.browserless.io for regional endpoints.
  const endpoint = `wss://production-sfo.browserless.io?token=${encodeURIComponent(TOKEN)}`;

  const browser = await chromium.connectOverCDP(endpoint);
  try {
    // Use the default context. newContext() does not inherit launch settings.
    const context = browser.contexts()[0] ?? (await browser.newContext());
    const page = await context.newPage();

    await page.goto("https://www.example.com/");
    const title = await page.title();
    console.log(`The page's title is: ${title}`);
  } finally {
    await browser.close();
  }
}

getPageTitle().catch((error) => {
  console.error(redact(error instanceof Error ? error.message : String(error)));
  process.exit(1);
});
