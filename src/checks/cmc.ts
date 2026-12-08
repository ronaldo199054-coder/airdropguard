import type { Deps, Evidence, NormalizedTarget } from "../types.js";
import { errMsg, timedFetch } from "../http.js";
import { registrableDomain } from "../normalize.js";

/**
 * CoinMarketCap signal (new for Build with CMC Round 2).
 *
 * Question it answers: "Does the token this airdrop is about really belong to the site / X account
 * that is handing it out?" Scammers reuse a real token's name, symbol or contract on a fake claim site.
 * CMC keeps a curated record of each asset's official website, X account and contracts, so we:
 *   1. resolve the asset   — /v2/cryptocurrency/info?address=  (contract)  or  /v1/cryptocurrency/map?symbol= (ticker)
 *   2. compare its official website / X handle with the link the user was sent  (the core check)
 *   3. read live market data — /v2/cryptocurrency/quotes/latest  (rank, market cap, 24h volume)
 *   4. flag ticker collisions — many coins share one symbol; a claim site picking the obscure one is a red flag
 * Every evidence item carries the exact endpoint it came from. No key / CMC down → "unknown", weight 0.
 */

export const CMC_BASE = "https://pro-api.coinmarketcap.com";

export interface CmcOptions {
  apiKey?: string;
  baseUrl?: string;
}

type Coin = {
  id: number;
  name: string;
  symbol: string;
  slug: string;
  rank?: number | null;
  websites: string[];
  twitter: string[];
  contracts: { platform: string; address: string }[];
};

async function cmcGet(deps: Deps, opts: CmcOptions, path: string): Promise<{ url: string; status: number; body: any }> {
  const url = `${(opts.baseUrl ?? CMC_BASE).replace(/\/$/, "")}${path}`;
  const res = await timedFetch(deps, url, { headers: { accept: "application/json", "X-CMC_PRO_API_KEY": opts.apiKey ?? "" } });
  let body: any = null;
  try {
    body = await res.json();
  } catch { /* non-JSON */ }
  return { url, status: res.status, body };
}

function handleFromUrl(u: string): string | undefined {
  const m = u.match(/(?:twitter\.com|x\.com)\/(?:#!\/)?@?([A-Za-z0-9_]{1,15})/i);
  return m?.[1]?.toLowerCase();
}

function domainOf(u: string): string | undefined {
  try {
    return registrableDomain(new URL(u.startsWith("http") ? u : `https://${u}`).hostname.toLowerCase());
  } catch {
    return undefined;
  }
}

function toCoin(d: any): Coin {
  return {
    id: d.id,
    name: d.name,
    symbol: d.symbol,
    slug: d.slug,
    rank: d.rank ?? d.cmc_rank ?? null,
    websites: (d.urls?.website ?? []).filter(Boolean),
    twitter: (d.urls?.twitter ?? []).filter(Boolean),
    contracts: (d.contract_address ?? []).map((c: any) => ({ platform: c.platform?.name ?? c.platform?.coin?.name ?? "?", address: c.contract_address })),
  };
}

const isEvm = (c: string) => /^0x[0-9a-fA-F]{40}$/.test(c);
const isBase58 = (c: string) => /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(c);

export async function checkCmc(
  target: NormalizedTarget,
  input: { token?: string; contract?: string },
  deps: Deps,
  opts: CmcOptions = {},
): Promise<Evidence[]> {
  const contract = input.contract?.trim();
  const token = input.token?.trim().replace(/^\$/, "");
  const lookupContract = contract && (isEvm(contract) || isBase58(contract)) ? contract : undefined;
  if (!lookupContract && !token) return [];
  if (!opts.apiKey) {
    return [{ check: "cmc_listing", status: "unknown", weight: 0, detail: "CMC_API_KEY not set; CoinMarketCap check skipped." }];
  }

  const out: Evidence[] = [];
  let coin: Coin | undefined;
  let source = "";

  try {
    if (lookupContract) {
      const r = await cmcGet(deps, opts, `/v2/cryptocurrency/info?address=${encodeURIComponent(lookupContract)}`);
      source = r.url;
      if (r.status === 200 && r.body?.data) {
        const first = Object.values(r.body.data)[0];
        if (first) coin = toCoin(first);
      } else if (r.status === 400) {
        out.push({ check: "cmc_listing", status: "warn", weight: 10, detail: `Contract ${lookupContract} is not tracked by CoinMarketCap. Real airdrops are almost always for listed tokens; an unlisted contract on a claim page is a common drainer pattern.`, source });
        return out;
      } else {
        return [{ check: "cmc_listing", status: "unknown", weight: 0, detail: `CoinMarketCap returned HTTP ${r.status}${r.body?.status?.error_message ? `: ${r.body.status.error_message}` : ""}; listing not checked.`, source }];
      }
    } else if (token) {
      const r = await cmcGet(deps, opts, `/v1/cryptocurrency/map?symbol=${encodeURIComponent(token.toUpperCase())}`);
      source = r.url;
      const list: any[] = Array.isArray(r.body?.data) ? r.body.data : [];
      if (r.status === 400 || (r.status === 200 && list.length === 0)) {
        out.push({ check: "cmc_listing", status: "warn", weight: 10, detail: `No asset with ticker ${token.toUpperCase()} is listed on CoinMarketCap.`, source });
        return out;
      }
      if (r.status !== 200) {
        return [{ check: "cmc_listing", status: "unknown", weight: 0, detail: `CoinMarketCap returned HTTP ${r.status}; listing not checked.`, source }];
      }
      const ranked = [...list].sort((a, b) => (a.rank ?? 1e9) - (b.rank ?? 1e9));
      if (list.length > 1) {
        out.push({
          check: "cmc_ticker_collision",
          status: "info",
          weight: 0,
          detail: `${list.length} different assets on CoinMarketCap use the ticker ${token.toUpperCase()}; comparing against the highest-ranked one, ${ranked[0].name} (#${ranked[0].rank ?? "?"}). Fake airdrops often borrow a famous ticker.`,
          source,
          data: { candidates: ranked.slice(0, 5).map((c) => ({ id: c.id, name: c.name, slug: c.slug, rank: c.rank })) },
        });
      }
      const info = await cmcGet(deps, opts, `/v2/cryptocurrency/info?id=${ranked[0].id}`);
      source = info.url;
      const d = info.body?.data?.[String(ranked[0].id)];
      if (info.status !== 200 || !d) {
        return [...out, { check: "cmc_listing", status: "unknown", weight: 0, detail: `CoinMarketCap info lookup returned HTTP ${info.status}; official links not checked.`, source }];
      }
      coin = toCoin({ ...d, rank: ranked[0].rank });
    }
  } catch (e) {
    return [{ check: "cmc_listing", status: "unknown", weight: 0, detail: `CoinMarketCap unreachable (${errMsg(e)}); listing not checked.`, source: source || undefined }];
  }
  if (!coin) return [{ check: "cmc_listing", status: "unknown", weight: 0, detail: "CoinMarketCap returned no asset; listing not checked.", source }];

  const officialDomains = [...new Set(coin.websites.map(domainOf).filter((x): x is string => !!x))];
  const officialHandles = [...new Set(coin.twitter.map(handleFromUrl).filter((x): x is string => !!x))];
  const data = { cmc_id: coin.id, name: coin.name, symbol: coin.symbol, slug: coin.slug, official_websites: coin.websites, official_x: coin.twitter, cmc_page: `https://coinmarketcap.com/currencies/${coin.slug}/` };
  out.push({ check: "cmc_listing", status: "info", weight: 0, detail: `Token resolves to ${coin.name} (${coin.symbol}) on CoinMarketCap, id ${coin.id}.`, source, data });

  // Core: does the link / handle the user was sent belong to this asset?
  if ((target.kind === "url" || target.kind === "domain") && target.registrableDomain) {
    const td = target.registrableDomain.toLowerCase();
    if (officialDomains.length === 0) {
      out.push({ check: "cmc_official_site", status: "unknown", weight: 0, detail: `CoinMarketCap lists no official website for ${coin.name}; domain not compared.`, source });
    } else if (officialDomains.includes(td)) {
      out.push({ check: "cmc_official_site", status: "pass", weight: -15, detail: `${td} is ${coin.name}'s official website according to CoinMarketCap.`, source, data: { official_domains: officialDomains } });
    } else {
      out.push({ check: "cmc_official_site", status: "warn", weight: 25, detail: `CoinMarketCap lists ${coin.name}'s official site as ${officialDomains.join(", ")}, not ${td}. A claim page for ${coin.symbol} on another domain is a classic fake airdrop.`, source, data: { official_domains: officialDomains, target_domain: td } });
    }
  } else if (target.kind === "x_handle" && target.handle) {
    const h = target.handle.toLowerCase().replace(/^@/, "");
    if (officialHandles.length === 0) {
      out.push({ check: "cmc_official_x", status: "unknown", weight: 0, detail: `CoinMarketCap lists no X account for ${coin.name}; handle not compared.`, source });
    } else if (officialHandles.includes(h)) {
      out.push({ check: "cmc_official_x", status: "pass", weight: -15, detail: `@${h} is ${coin.name}'s official X account according to CoinMarketCap.`, source });
    } else {
      out.push({ check: "cmc_official_x", status: "warn", weight: 25, detail: `CoinMarketCap lists ${coin.name}'s X account as @${officialHandles.join(", @")}, not @${h}.`, source, data: { official_handles: officialHandles } });
    }
  }

  // Market data: context, and a mild warning for assets nobody trades.
  try {
    const q = await cmcGet(deps, opts, `/v2/cryptocurrency/quotes/latest?id=${coin.id}&convert=USD`);
    const d = q.body?.data?.[String(coin.id)];
    const usd = d?.quote?.USD;
    if (q.status === 200 && usd) {
      const mcap = usd.market_cap ?? 0;
      const vol = usd.volume_24h ?? 0;
      const qdata = { cmc_rank: d.cmc_rank, price_usd: usd.price, market_cap_usd: mcap, volume_24h_usd: vol, last_updated: usd.last_updated };
      const fmt = (n: number) => `$${Math.round(n).toLocaleString("en-US")}`;
      if (vol < 10_000) {
        out.push({ check: "cmc_market", status: "warn", weight: 5, detail: `${coin.symbol} traded only ${fmt(vol)} in the last 24h (rank #${d.cmc_rank ?? "?"}). Thin markets make "free token" offers easy to fake and hard to sell.`, source: q.url, data: qdata });
      } else {
        out.push({ check: "cmc_market", status: "info", weight: 0, detail: `${coin.symbol}: rank #${d.cmc_rank ?? "?"}, market cap ${fmt(mcap)}, 24h volume ${fmt(vol)}.`, source: q.url, data: qdata });
      }
    } else {
      out.push({ check: "cmc_market", status: "unknown", weight: 0, detail: `CoinMarketCap quotes returned HTTP ${q.status}; market data not read.`, source: q.url });
    }
  } catch (e) {
    out.push({ check: "cmc_market", status: "unknown", weight: 0, detail: `CoinMarketCap quotes unreachable (${errMsg(e)}).` });
  }

  return out;
}
