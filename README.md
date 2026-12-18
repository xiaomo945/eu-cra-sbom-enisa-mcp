# EU Cyber Resilience Act (CRA) SBOM & ENISA 24h Dossier Auditor (`flyinghippo/eu-cra-sbom-enisa-mcp`)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-xiaomo945-eu-cra-sbom-enisa-mcp-0d1b2c86/badge.svg)](https://www.tensorblock.co/mcp/servers/github-xiaomo945-eu-cra-sbom-enisa-mcp-0d1b2c86)

[![Glama MCP Server](https://glama.ai/mcp/servers/xiaomo945/eu-cra-sbom-enisa-mcp/badges/score.svg)](https://glama.ai/mcp/servers/xiaomo945/eu-cra-sbom-enisa-mcp)

> 🔍 **Glama MCP Listing & Inspector**: Browse tool schemas, inspect quality checks, or test live via [Glama MCP Inspector](https://glama.ai/mcp/inspector) on [https://glama.ai/mcp/servers/xiaomo945/eu-cra-sbom-enisa-mcp](https://glama.ai/mcp/servers/xiaomo945/eu-cra-sbom-enisa-mcp).

Zero-Playwright **Apify Pay-Per-Event (PPE)** Actor & **Model Context Protocol (MCP)** server (`mcpReady: true`) for EU Regulation (EU) 2024/2847 compliance: audits CycloneDX/SPDX SBOM fields (`purl`, version, supplier, hashes) for Dec 2027 Annex I readiness and computes exact **Article 14 ENISA SRP 24h / 72h / 14d** reporting deadlines (mandatory since September 11, 2026).

- ⚡ **Audit EU CRA SBOM & ENISA 24h Timelines in 60s (Free Browser Sandbox)**: [EU CRA SBOM & ENISA Kit (`tryouraitools.com`)](https://tryouraitools.com/tools/eu-cra-sbom-enisa-kit/) · [Compliance Hub (`/kit/`)](https://tryouraitools.com/kit/)
- 🔑 **Offline Pro Kits (`One-Time Commercial License`)**: [**Buy `CR1` Pro (`$79` Creem)**](https://www.creem.io/product/prod_4wdOpmHFn0EbNKw1m63Hbg) · [**Buy `BP1` All-Access (`$149` Creem)**](https://www.creem.io/product/prod_4IW32tBICwiOF5P6j1QdEG) · [Enterprise Agentic Ops & MCP Security Kit (`$99` Gumroad)](https://9062378722276.gumroad.com/l/enterprise-agentic-ops-mcp-security-kit)

## Quick Install in Claude Code / Claude Desktop / Cursor (`mcp.json`)

```json
{
  "mcpServers": {
    "eu-cra-sbom-enisa-mcp": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://mcp.apify.com/?actors=flyinghippo/eu-cra-sbom-enisa-mcp"]
    }
  }
}
```

Or run locally via stdio without cloud dependencies:

```bash
node src/main.mjs --mcp-stdio
```

## Pay-Per-Event Pricing & MCP Tools

| Tool / PPE Event | Price (USD) | EU CRA Compliance Check |
|---|---|---|
| `actor-start` | `$0.0005` | Actor startup / MCP initialization |
| `sbom-cra-audit` | `$0.005` | Validates CycloneDX >= 1.4 or SPDX >= 2.2 JSON for PURLs, component versions, integrity hashes, and manufacturer/supplier fields |
| `enisa-24h-dossier` | `$0.006` | Generates Art. 14 24h early warning, 72h notification, and 14d/1m final report timestamps plus Annex III/IV product classification |

## Offline Compliance Kits & Notice

- Offline EU & Security Kits: https://tryouraitools.com/kit/
- Auxiliary formatting & deadline readiness helper only; does not replace EU Notified Body conformity assessment or legal counsel.

## Local Verification

```bash
npm test
```
