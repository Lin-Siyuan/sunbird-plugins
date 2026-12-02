// @description Two-way privacy shield: strips tracking tokens cleanly from social, YouTube & web links sent and received across Discord (Desktop & Android)
// @version 1.0.0
// @author ACSE Shield Pro
// @permissions messages gateway discord
"use strict";
(() => {
  // ---------------------------------------------------------------------------
  // 1. Settings (Cross-platform types only: switch, text, select, button)
  // ---------------------------------------------------------------------------
  const settings = phoenix.settings.define({
    enabled: {
      type: "switch",
      title: "Enable Clean Social Links",
      description: "Master switch for automatic link tracker stripping inside Discord",
      default: true
    },
    protectOutgoing: {
      type: "switch",
      title: "Sanitize Outgoing Messages & Edits",
      description: "Clean URLs automatically before messages, edits, or slash posts leave Discord",
      default: true
    },
    protectIncoming: {
      type: "switch",
      title: "Sanitize Incoming Messages & History",
      description: "Strip trackers from received messages, forwarded snapshots, and loaded chat history",
      default: true
    },
    cleanEmbedUrls: {
      type: "switch",
      title: "Clean Social Embed Links",
      description: "Also strip trackers from clickable embed title URLs without touching media/CDN images",
      default: true
    },
    zeroQuerySocial: {
      type: "switch",
      title: "Zero-Query Policy on Social Media",
      description: "Wipe all ?query parameters and #fragments on Instagram, Threads, X/Twitter, TikTok, Facebook, Reddit, LinkedIn, Pinterest, Spotify, Twitch, Snapchat",
      default: true
    },
    preserveIgTrailingSlash: {
      type: "switch",
      title: "Preserve Canonical Instagram / Threads Trailing Slash",
      description: "Keep canonical trailing / on Instagram & Threads reel, post, tv, and share URLs",
      default: true
    },
    youtubeSmartFilter: {
      type: "switch",
      title: "Smart YouTube Sanitizer",
      description: "Strip share trackers (si, feature, pp, utm_*) while keeping v, t, start, list, index",
      default: true
    },
    universalTrackers: {
      type: "switch",
      title: "Strip Universal Trackers on All Other Sites",
      description: "Remove utm_*, ref_*, fbclid, gclid, igsh, srtk, twclid, ttclid, etc. across the web",
      default: true
    },
    preserveFragmentOnGeneral: {
      type: "switch",
      title: "Preserve #section Anchors on General Websites",
      description: "Keep #fragment anchors on non-social sites (docs, GitHub, Wikipedia) while still stripping fragments on YouTube & social domains",
      default: true
    },
    showBadge: {
      type: "switch",
      title: "Show Shield Badge Under Cleaned Messages",
      description: "Display a subtle emerald indicator below incoming messages when trackers were stripped",
      default: true,
      onChange: () => refreshVisibleBadges()
    },
    showOutgoingToast: {
      type: "switch",
      title: "Toast When Outgoing Links Are Cleaned",
      description: "Show a quick confirmation banner whenever outgoing trackers are stripped",
      default: true
    },
    extraZeroQueryDomains: {
      type: "text",
      title: "Extra Zero-Query Domains",
      description: "Comma-separated domains where all ?queries should be wiped (e.g. bsky.app, substack.com)",
      default: ""
    },
    extraTrackingParams: {
      type: "text",
      title: "Extra Tracker Parameters",
      description: "Comma-separated query parameter names to strip everywhere (e.g. ref_id, share_token)",
      default: ""
    },
    allowlistDomains: {
      type: "text",
      title: "Domain Allowlist (Bypass)",
      description: "Comma-separated domains left completely untouched (e.g. example.com, internal.site)",
      default: ""
    },
    viewStats: {
      type: "button",
      title: "View Shield Statistics & Policy Summary",
      description: "Inspect total sanitized URLs, stripped parameters, and active rules",
      onPress: () => showStatsReport()
    },
    resetStats: {
      type: "button",
      title: "Reset Shield Counters",
      description: "Clear stored link and parameter counters on this device",
      onPress: () => resetStoredStats()
    }
  });

  // ---------------------------------------------------------------------------
  // 2. Domain Lists & Parameter Rules (Parity with CleanSocialLinks + ACSE)
  // ---------------------------------------------------------------------------
  const ZERO_QUERY_SOCIAL_DOMAINS = [
    "instagram.com",
    "instagr.am",
    "threads.net",
    "threads.com",
    "x.com",
    "twitter.com",
    "t.co",
    "tiktok.com",
    "facebook.com",
    "fb.watch",
    "fb.com",
    "reddit.com",
    "redd.it",
    "linkedin.com",
    "pinterest.com",
    "pin.it",
    "spotify.com",
    "twitch.tv",
    "snapchat.com"
  ];

  // Embed-fixer mirror hosts so clean-social-links and fix-embeds work cleanly in either order
  const EMBED_MIRROR_DOMAINS = [
    "fixupx.com",
    "fxtwitter.com",
    "vxtwitter.com",
    "twittpr.com",
    "girlcockx.com",
    "goyimx.com",
    "kkinstagram.com",
    "ddinstagram.com",
    "eeinstagram.com",
    "vxinstagram.com",
    "instagramez.com",
    "kirkstagram.com",
    "tnktok.com",
    "vxtiktok.com",
    "tfxktok.com",
    "rxddit.com",
    "vxreddit.com"
  ];

  const YOUTUBE_DOMAINS = [
    "youtube.com",
    "youtu.be",
    "youtube-nocookie.com"
  ];

  const YOUTUBE_PRESERVED_KEYS = new Set([
    "v",
    "t",
    "start",
    "list",
    "index"
  ]);

  const UNIVERSAL_TRACKING_KEYS = new Set([
    // Google / Analytics / Ads
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "utm_name",
    "gclid",
    "dclid",
    "wbraid",
    "gbraid",
    "s_kwcid",
    // Meta / Facebook / Instagram
    "fbclid",
    "igshid",
    "igsh",
    "srtk",
    "share_id",
    // Microsoft / Bing
    "msclkid",
    // Twitter / X
    "twclid",
    // TikTok
    "ttclid",
    // Yandex / Yahoo
    "yclid",
    "ym_debug",
    "_openstat",
    // Email / Marketing Automation
    "mc_cid",
    "mc_eid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "vero_id",
    "oly_enc_id",
    "oly_anon_id",
    "rb_clickid",
    "wickedid",
    "sc_cid",
    "__s",
    "spm",
    "scm",
    // Referrals & Telemetry
    "ref_src",
    "ref_url",
    "ref",
    "source",
    "aff_platform",
    "aff_trace_key"
  ]);

  const UNIVERSAL_PREFIXES = ["utm_", "ref_", "mtm_", "pk_", "hsa_"];

  const DISCORD_INTERNAL_CDN = [
    "cdn.discordapp.com",
    "media.discordapp.net",
    "cdn.discord.com",
    "attachments.discord.com"
  ];

  const IG_THREADS_TRAILING_RE = /^\/(reel|reels|p|tv|share)\/[^/]+$/i;
  const IG_THREADS_HOST_RE = /(^|\.)(instagram\.com|instagr\.am|threads\.net|threads\.com|kkinstagram\.com|ddinstagram\.com|eeinstagram\.com|vxinstagram\.com|instagramez\.com)$/i;
  const DISCORD_EXT_MEDIA_RE = /^images-ext-\d+\.discordapp\.net$/i;

  const EMERALD_ARGB = 0xff10b981;
  const STATS_KEY = "clean_social_links:stats_v1";
  const MAX_BADGE_CACHE = 512;

  // ---------------------------------------------------------------------------
  // 3. Persistent Statistics & Per-Message LRU Cache
  // ---------------------------------------------------------------------------
  const loadStats = () => {
    try {
      const saved = phoenix.storage.get(STATS_KEY);
      if (saved && typeof saved === "object") {
        return {
          urlsCleaned: Number(saved.urlsCleaned) || 0,
          tokensStripped: Number(saved.tokensStripped) || 0,
          outgoingCleaned: Number(saved.outgoingCleaned) || 0,
          incomingCleaned: Number(saved.incomingCleaned) || 0,
          topTokens: saved.topTokens && typeof saved.topTokens === "object" ? { ...saved.topTokens } : {}
        };
      }
    } catch (_) {}
    return {
      urlsCleaned: 0,
      tokensStripped: 0,
      outgoingCleaned: 0,
      incomingCleaned: 0,
      topTokens: {}
    };
  };

  let stats = loadStats();
  const messageBadges = new Map();

  const saveStats = () => {
    try {
      phoenix.storage.set(STATS_KEY, stats);
    } catch (_) {}
  };

  const recordStats = (direction, urlsCount, tokens) => {
    if (!urlsCount && (!tokens || tokens.length === 0)) return;
    const strippedLen = tokens ? tokens.length : 0;
    stats.urlsCleaned += urlsCount;
    stats.tokensStripped += strippedLen;
    if (direction === "out") stats.outgoingCleaned += urlsCount;
    else if (direction === "in") stats.incomingCleaned += urlsCount;
    if (tokens) {
      for (const tok of tokens) {
        const k = String(tok).toLowerCase().slice(0, 48);
        if (!k) continue;
        stats.topTokens[k] = (stats.topTokens[k] || 0) + 1;
      }
      // Trim topTokens map size cleanly if it grows large
      const entries = Object.entries(stats.topTokens);
      if (entries.length > 64) {
        entries.sort((a, b) => b[1] - a[1]);
        stats.topTokens = Object.fromEntries(entries.slice(0, 48));
      }
    }
    saveStats();
  };

  const setBadge = (messageId, tokens) => {
    if (!messageId || !tokens || tokens.length === 0) return;
    messageBadges.delete(messageId);
    messageBadges.set(messageId, tokens.slice(0, 6));
    if (messageBadges.size > MAX_BADGE_CACHE) {
      const oldestKey = messageBadges.keys().next().value;
      if (oldestKey !== undefined) messageBadges.delete(oldestKey);
    }
  };

  // ---------------------------------------------------------------------------
  // 4. Pure-JS URL Parser & Sanitization Engine (Zero `URL`/`URLSearchParams`)
  // ---------------------------------------------------------------------------
  const parseList = (raw) => {
    if (!raw || typeof raw !== "string") return [];
    return raw
      .split(/[\s,;]+/)
      .map((item) =>
        item
          .trim()
          .toLowerCase()
          .replace(/^https?:\/\//, "")
          .replace(/\/.*$/, "")
          .replace(/^\*\./, "")
          .replace(/\.+$/, "")
      )
      .filter(Boolean);
  };

  const parseParamList = (raw) => {
    if (!raw || typeof raw !== "string") return [];
    return raw
      .split(/[\s,;]+/)
      .map((item) => item.trim().toLowerCase().replace(/^[?&]/, ""))
      .filter(Boolean);
  };

  const hostMatches = (host, domainList) => {
    if (!host) return false;
    for (let i = 0; i < domainList.length; i++) {
      const d = domainList[i];
      if (host === d || host.endsWith("." + d)) return true;
    }
    return false;
  };

  const safeDecode = (s) => {
    if (!s || !s.includes("%")) return s;
    try {
      return decodeURIComponent(s);
    } catch (_) {
      return s;
    }
  };

  /**
   * Splits an HTTP(S) URL cleanly without relying on browser `URL`.
   * Preserves original encoding of kept path & query parameters.
   */
  const splitUrl = (rawUrl) => {
    if (typeof rawUrl !== "string") return null;
    const schemeIdx = rawUrl.indexOf("://");
    if (schemeIdx <= 0) return null;
    const scheme = rawUrl.slice(0, schemeIdx).toLowerCase();
    if (scheme !== "http" && scheme !== "https") return null;

    const hashIdx = rawUrl.indexOf("#", schemeIdx + 3);
    const hash = hashIdx === -1 ? "" : rawUrl.slice(hashIdx);
    const beforeHash = hashIdx === -1 ? rawUrl : rawUrl.slice(0, hashIdx);

    const restStart = schemeIdx + 3;
    const qIdx = beforeHash.indexOf("?", restStart);
    const query = qIdx === -1 ? "" : beforeHash.slice(qIdx + 1);
    const preQuery = qIdx === -1 ? beforeHash : beforeHash.slice(0, qIdx);

    const slashIdx = preQuery.indexOf("/", restStart);
    const authority = slashIdx === -1 ? preQuery.slice(restStart) : preQuery.slice(restStart, slashIdx);
    const pathname = slashIdx === -1 ? "" : preQuery.slice(slashIdx);
    if (!authority) return null;

    const atIdx = authority.lastIndexOf("@");
    const hostPort = atIdx === -1 ? authority : authority.slice(atIdx + 1);
    let rawHost = hostPort;
    if (hostPort.startsWith("[")) {
      const closeBracket = hostPort.indexOf("]");
      rawHost = closeBracket === -1 ? hostPort : hostPort.slice(0, closeBracket + 1);
    } else {
      const colonIdx = hostPort.indexOf(":");
      rawHost = colonIdx === -1 ? hostPort : hostPort.slice(0, colonIdx);
    }
    const host = rawHost.toLowerCase().replace(/\.+$/, "");
    if (!host) return null;

    return {
      scheme: rawUrl.slice(0, schemeIdx),
      authority,
      host,
      pathname,
      hasQuestionMark: qIdx !== -1,
      query,
      hash
    };
  };

  const buildUrl = (parts, newPath, newQuery, newHash) => {
    const q = newQuery ? `?${newQuery}` : "";
    const h = newHash || "";
    return `${parts.scheme}://${parts.authority}${newPath}${q}${h}`;
  };

  const cleanUrl = (rawUrl) => {
    if (!settings.enabled) {
      return { url: rawUrl, strippedCount: 0, strippedTokens: [] };
    }
    const parts = splitUrl(rawUrl);
    if (!parts) {
      return { url: rawUrl, strippedCount: 0, strippedTokens: [] };
    }

    const { host, pathname, query, hash } = parts;

    // Never touch Discord CDN attachment/proxy URLs (they carry signature params ex/is/hm)
    if (hostMatches(host, DISCORD_INTERNAL_CDN) || DISCORD_EXT_MEDIA_RE.test(host)) {
      return { url: rawUrl, strippedCount: 0, strippedTokens: [] };
    }

    // Domain allowlist bypass
    const allowlist = parseList(settings.allowlistDomains);
    if (allowlist.length > 0 && hostMatches(host, allowlist)) {
      return { url: rawUrl, strippedCount: 0, strippedTokens: [] };
    }

    const strippedTokens = [];
    const pairs = query ? query.split("&").filter((p) => p.length > 0) : [];

    // --- RULE 1: YouTube Smart Sanitizer ---
    if (settings.youtubeSmartFilter && hostMatches(host, YOUTUBE_DOMAINS)) {
      const keptPairs = [];
      const isSearchPage = pathname.toLowerCase().startsWith("/results");

      for (let i = 0; i < pairs.length; i++) {
        const pair = pairs[i];
        const eqIdx = pair.indexOf("=");
        const rawKey = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
        const keyLower = safeDecode(rawKey).toLowerCase();

        if (YOUTUBE_PRESERVED_KEYS.has(keyLower) || (isSearchPage && keyLower === "search_query")) {
          keptPairs.push(pair);
        } else {
          strippedTokens.push(keyLower || rawKey);
        }
      }

      const hadHashTelemetry = hash.length > 1;
      if (strippedTokens.length > 0 || (hadHashTelemetry && !/^#t=/i.test(hash))) {
        if (hadHashTelemetry && !/^#t=/i.test(hash)) strippedTokens.push("#fragment");
        const nextHash = /^#t=/i.test(hash) ? hash : "";
        const nextUrl = buildUrl(parts, pathname, keptPairs.join("&"), nextHash);
        return {
          url: nextUrl,
          strippedCount: strippedTokens.length,
          strippedTokens
        };
      }

      // Drop lone trailing '?' or empty '#' if present
      if (parts.hasQuestionMark && !query && !hash) {
        return { url: buildUrl(parts, pathname, "", ""), strippedCount: 0, strippedTokens: [] };
      }
      return { url: rawUrl, strippedCount: 0, strippedTokens: [] };
    }

    // --- RULE 2: Zero-Query Policy on Social Media + Mirror Domains ---
    if (settings.zeroQuerySocial) {
      const extraZero = parseList(settings.extraZeroQueryDomains);
      const isSocial =
        hostMatches(host, ZERO_QUERY_SOCIAL_DOMAINS) ||
        hostMatches(host, EMBED_MIRROR_DOMAINS) ||
        (extraZero.length > 0 && hostMatches(host, extraZero));

      if (isSocial) {
        for (let i = 0; i < pairs.length; i++) {
          const pair = pairs[i];
          const eqIdx = pair.indexOf("=");
          const rawKey = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
          strippedTokens.push(safeDecode(rawKey).toLowerCase() || rawKey);
        }
        const hadHash = hash.length > 0;
        if (hadHash && strippedTokens.length === 0) {
          strippedTokens.push("#fragment");
        }

        let nextPath = pathname;
        if (
          settings.preserveIgTrailingSlash &&
          IG_THREADS_HOST_RE.test(host) &&
          IG_THREADS_TRAILING_RE.test(nextPath)
        ) {
          nextPath += "/";
        }

        if (strippedTokens.length > 0 || parts.hasQuestionMark || hadHash) {
          const nextUrl = buildUrl(parts, nextPath, "", "");
          return {
            url: nextUrl,
            strippedCount: Math.max(strippedTokens.length, parts.hasQuestionMark || hadHash ? 1 : 0),
            strippedTokens
          };
        }

        // Canonical trailing slash normalization even when no query was attached
        if (nextPath !== pathname) {
          return {
            url: buildUrl(parts, nextPath, "", ""),
            strippedCount: 0,
            strippedTokens: []
          };
        }
        return { url: rawUrl, strippedCount: 0, strippedTokens: [] };
      }
    }

    // --- RULE 3: Universal Tracking Parameters on All Other Websites ---
    if (settings.universalTrackers && pairs.length > 0) {
      const extraParams = parseParamList(settings.extraTrackingParams);
      const keptPairs = [];
      const isSoundCloud = hostMatches(host, ["soundcloud.com"]);

      for (let i = 0; i < pairs.length; i++) {
        const pair = pairs[i];
        const eqIdx = pair.indexOf("=");
        const rawKey = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
        const keyLower = safeDecode(rawKey).toLowerCase();

        const isTracking =
          UNIVERSAL_TRACKING_KEYS.has(keyLower) ||
          UNIVERSAL_PREFIXES.some((p) => keyLower.startsWith(p)) ||
          (isSoundCloud && keyLower === "si") ||
          extraParams.includes(keyLower);

        if (isTracking) {
          strippedTokens.push(keyLower || rawKey);
        } else {
          keptPairs.push(pair);
        }
      }

      if (strippedTokens.length > 0) {
        const nextHash = settings.preserveFragmentOnGeneral ? hash : "";
        const nextUrl = buildUrl(parts, pathname, keptPairs.join("&"), nextHash);
        return {
          url: nextUrl,
          strippedCount: strippedTokens.length,
          strippedTokens
        };
      }
    }

    return { url: rawUrl, strippedCount: 0, strippedTokens: [] };
  };

  // ---------------------------------------------------------------------------
  // 5. Text Scanner with Balanced Parentheses & Discord Punctuation Boundaries
  // ---------------------------------------------------------------------------
  const isStopChar = (ch) =>
    ch === " " ||
    ch === "\t" ||
    ch === "\n" ||
    ch === "\r" ||
    ch === "<" ||
    ch === ">" ||
    ch === '"' ||
    ch === "`" ||
    ch === "|";

  const scanLinkLength = (text, start) => {
    let i = start;
    let parenDepth = 0;
    const len = text.length;

    while (i < len) {
      const ch = text[i];
      if (isStopChar(ch)) break;
      if (ch === "(") {
        parenDepth++;
        i++;
        continue;
      }
      if (ch === ")") {
        if (parenDepth > 0) {
          parenDepth--;
          i++;
          continue;
        }
        break;
      }
      i++;
    }
    return i - start;
  };

  const splitTrailingPunctuation = (link) => {
    let end = link.length;
    while (end > 0) {
      if (
        (end >= 2 && (link.slice(end - 2, end) === "**" || link.slice(end - 2, end) === "~~" || link.slice(end - 2, end) === "__"))
      ) {
        end -= 2;
        continue;
      }
      const last = link[end - 1];
      if (last === "." || last === "," || last === "!" || last === "?" || last === ";" || last === ":" || last === "]" || last === "'") {
        end--;
        continue;
      }
      break;
    }
    return [link.slice(0, end), link.slice(end)];
  };

  const sanitizeText = (text) => {
    if (typeof text !== "string" || (!text.includes("http://") && !text.includes("https://") && !text.includes("HTTP"))) {
      return { text, changed: false, urlsCleaned: 0, strippedTokens: [], cleanUrls: [] };
    }

    let out = "";
    let cursor = 0;
    let urlsCleaned = 0;
    const allTokens = [];
    const cleanUrls = [];
    let changed = false;

    const lower = text.toLowerCase();
    while (cursor < text.length) {
      const idxHttps = lower.indexOf("https://", cursor);
      const idxHttp = lower.indexOf("http://", cursor);
      let start = -1;
      if (idxHttps !== -1 && idxHttp !== -1) start = Math.min(idxHttps, idxHttp);
      else start = idxHttps !== -1 ? idxHttps : idxHttp;

      if (start === -1) {
        out += text.slice(cursor);
        break;
      }

      // Skip false mid-word hits like "foohttp://"
      if (start > 0 && /[a-z0-9]/i.test(text[start - 1])) {
        out += text.slice(cursor, start + 4);
        cursor = start + 4;
        continue;
      }

      out += text.slice(cursor, start);
      const rawLen = scanLinkLength(text, start);
      const candidate = text.slice(start, start + rawLen);
      const [rawUrl, trailing] = splitTrailingPunctuation(candidate);
      const res = cleanUrl(rawUrl);

      if (res.url !== rawUrl) {
        changed = true;
      }
      if (res.strippedCount > 0) {
        urlsCleaned++;
        for (const t of res.strippedTokens) allTokens.push(t);
      }

      if (splitUrl(res.url)) {
        cleanUrls.push(res.url);
      }

      out += res.url + trailing;
      cursor = start + rawLen;
    }

    return {
      text: changed ? out : text,
      changed,
      urlsCleaned,
      strippedTokens: allTokens,
      cleanUrls
    };
  };

  // Mutates an incoming Message/Snapshot/Embed object cleanly in-place
  const sanitizeMessageInPlace = (msg) => {
    if (!msg || typeof msg !== "object") return { changed: false, urlsCleaned: 0, strippedTokens: [] };
    let changed = false;
    let urlsCleaned = 0;
    const strippedTokens = [];

    if (typeof msg.content === "string" && msg.content.length > 0) {
      const res = sanitizeText(msg.content);
      if (res.changed) {
        msg.content = res.text;
        changed = true;
        urlsCleaned += res.urlsCleaned;
        for (const t of res.strippedTokens) strippedTokens.push(t);
      }
    }

    if (settings.cleanEmbedUrls && Array.isArray(msg.embeds)) {
      for (const embed of msg.embeds) {
        if (embed && typeof embed.url === "string" && embed.url.startsWith("http")) {
          const res = cleanUrl(embed.url);
          if (res.url !== embed.url) {
            embed.url = res.url;
            changed = true;
            if (res.strippedCount > 0) {
              urlsCleaned++;
              for (const t of res.strippedTokens) strippedTokens.push(t);
            }
          }
        }
      }
    }

    if (msg.referenced_message && typeof msg.referenced_message === "object") {
      const refRes = sanitizeMessageInPlace(msg.referenced_message);
      if (refRes.changed) {
        changed = true;
        urlsCleaned += refRes.urlsCleaned;
        for (const t of refRes.strippedTokens) strippedTokens.push(t);
      }
    }

    if (Array.isArray(msg.message_snapshots)) {
      for (const snap of msg.message_snapshots) {
        if (snap && snap.message && typeof snap.message === "object") {
          const snapRes = sanitizeMessageInPlace(snap.message);
          if (snapRes.changed) {
            changed = true;
            urlsCleaned += snapRes.urlsCleaned;
            for (const t of snapRes.strippedTokens) strippedTokens.push(t);
          }
        }
      }
    }

    return { changed, urlsCleaned, strippedTokens };
  };

  // ---------------------------------------------------------------------------
  // 6. UI Helpers (Badge Accessory, Notifications, Stats Report)
  // ---------------------------------------------------------------------------
  const notifyUser = (title, body) => {
    try {
      if (typeof phoenix.ui.notify === "function") {
        phoenix.ui.notify({
          title,
          body,
          accent: EMERALD_ARGB,
          durationMs: 4200
        });
        return;
      }
    } catch (_) {}
    try {
      phoenix.ui.toast(body ? `${title}: ${body}` : title);
    } catch (_) {}
  };

  const badgeAccessory = phoenix.ui.addMessageAccessory({
    placement: "content",
    priority: 1,
    render({ messageId }) {
      if (!settings.enabled || !settings.showBadge) return null;
      const tokens = messageBadges.get(messageId);
      if (!tokens || tokens.length === 0) return null;
      const preview = tokens.slice(0, 4).join(", ") + (tokens.length > 4 ? ", …" : "");
      return {
        text: `Shield cleaned (${preview})`,
        color: EMERALD_ARGB
      };
    }
  });

  const refreshVisibleBadges = () => {
    if (typeof badgeAccessory?.update !== "function") return;
    for (const id of messageBadges.keys()) {
      try {
        badgeAccessory.update(id);
      } catch (_) {}
    }
  };

  const formatStatsText = () => {
    const top = Object.entries(stats.topTokens)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8)
      .map(([k, v]) => `  - ${k}: ${v}`)
      .join("\n");

    return [
      `Platform: ${phoenix.platform}`,
      `Shield Status: ${settings.enabled ? "ACTIVE" : "DISABLED"}`,
      `URLs Sanitized: ${stats.urlsCleaned}`,
      `  - Outgoing Protected: ${stats.outgoingCleaned}`,
      `  - Incoming Protected: ${stats.incomingCleaned}`,
      `Total Trackers Stripped: ${stats.tokensStripped}`,
      "",
      "Top Stripped Trackers:",
      top || "  (none stripped yet)"
    ].join("\n");
  };

  const showStatsReport = () => {
    const summary = formatStatsText();
    try {
      if (typeof phoenix.ui.openPage === "function") {
        let handle;
        handle = phoenix.ui.openPage({
          title: "Clean Social Links — Privacy Shield",
          sections: [
            {
              type: "code",
              title: "Protection Counters",
              text: summary,
              monospace: true
            },
            {
              type: "text",
              title: "Active Policy Summary",
              text: [
                `• Outgoing (Composer & Edits): ${settings.protectOutgoing ? "On" : "Off"}`,
                `• Incoming (Gateway & History): ${settings.protectIncoming ? "On" : "Off"}`,
                `• Zero-Query Social Domains: ${settings.zeroQuerySocial ? "On" : "Off"}`,
                `• Smart YouTube Filter (keeps v, t, start, list, index): ${settings.youtubeSmartFilter ? "On" : "Off"}`,
                `• Universal Tracker Stripping (utm_*, fbclid, gclid, igsh, srtk...): ${settings.universalTrackers ? "On" : "Off"}`
              ].join("\n")
            },
            {
              type: "buttons",
              title: "Actions",
              buttons: [
                {
                  label: "Copy Stats",
                  onPress() {
                    phoenix.ui.copy(summary);
                    phoenix.ui.toast("Copied shield stats to clipboard");
                  }
                },
                {
                  label: "Reset Counters",
                  danger: true,
                  onPress() {
                    resetStoredStats();
                    handle?.close?.();
                  }
                }
              ]
            }
          ]
        });
        return;
      }
    } catch (_) {}
    notifyUser("Clean Social Links Stats", `${stats.urlsCleaned} URLs cleaned · ${stats.tokensStripped} trackers stripped`);
  };

  const resetStoredStats = () => {
    stats = {
      urlsCleaned: 0,
      tokensStripped: 0,
      outgoingCleaned: 0,
      incomingCleaned: 0,
      topTokens: {}
    };
    messageBadges.clear();
    try {
      phoenix.storage.delete(STATS_KEY);
    } catch (_) {}
    refreshVisibleBadges();
    phoenix.ui.toast("Clean Social Links counters reset");
  };

  // ---------------------------------------------------------------------------
  // 7. Outgoing Protection Hooks (Composer + REST Send/Edit/Thread)
  // ---------------------------------------------------------------------------
  const handleOutgoingText = (text, sourceLabel) => {
    if (!settings.enabled || !settings.protectOutgoing || typeof text !== "string" || !/https?:\/\//i.test(text)) {
      return null;
    }
    const res = sanitizeText(text);
    if (!res.changed) return null;

    if (res.urlsCleaned > 0) {
      recordStats("out", res.urlsCleaned, res.strippedTokens);
      if (settings.showOutgoingToast) {
        const plural = res.strippedTokens.length === 1 ? "tracker" : "trackers";
        phoenix.ui.toast(`Stripped ${res.strippedTokens.length} ${plural} (${sourceLabel})`);
      }
    }
    return res.text;
  };

  const removers = [];

  if (phoenix.messages && typeof phoenix.messages.onSend === "function") {
    removers.push(
      phoenix.messages.onSend((text) => {
        const cleaned = handleOutgoingText(text, "outgoing");
        return cleaned !== null ? cleaned : void 0;
      })
    );
  }

  // Catch message edits (PATCH), fallback REST sends (POST), and forum/thread starts
  if (phoenix.discord && typeof phoenix.discord.onRequest === "function") {
    const interceptOutgoingBody = (req, label) => {
      if (!settings.enabled || !settings.protectOutgoing) return;
      if (typeof req.body !== "string" || !req.body.trimStart().startsWith("{")) return;
      const body = req.json();
      if (!body || typeof body !== "object") return;

      let touched = false;
      if (typeof body.content === "string") {
        const cleaned = handleOutgoingText(body.content, label);
        if (cleaned !== null) {
          body.content = cleaned;
          touched = true;
        }
      }
      if (body.message && typeof body.message.content === "string") {
        const cleanedSnap = handleOutgoingText(body.message.content, label);
        if (cleanedSnap !== null) {
          body.message.content = cleanedSnap;
          touched = true;
        }
      }

      if (touched) return { body };
    };

    removers.push(
      phoenix.discord.onRequest({ method: "PATCH", pathPrefix: "/channels/", pathIncludes: "/messages/" }, (req) =>
        interceptOutgoingBody(req, "edit")
      )
    );
    removers.push(
      phoenix.discord.onRequest({ method: "POST", pathPrefix: "/channels/", pathSuffix: "/messages" }, (req) =>
        interceptOutgoingBody(req, "outgoing")
      )
    );
    removers.push(
      phoenix.discord.onRequest({ method: "POST", pathPrefix: "/channels/", pathSuffix: "/threads" }, (req) =>
        interceptOutgoingBody(req, "thread")
      )
    );
  }

  // ---------------------------------------------------------------------------
  // 8. Incoming Protection Hooks (Gateway Create/Update + REST History Fetch)
  // ---------------------------------------------------------------------------
  const processIncomingMessage = (message, isUpdate) => {
    if (!settings.enabled || !settings.protectIncoming || !message || typeof message !== "object") return;
    const res = sanitizeMessageInPlace(message);
    if (res.urlsCleaned > 0) {
      recordStats("in", res.urlsCleaned, res.strippedTokens);
      if (message.id) {
        setBadge(message.id, res.strippedTokens);
        if (isUpdate) badgeAccessory.update?.(message.id);
      }
    }
  };

  if (phoenix.gateway?.messageCreate) {
    phoenix.hook(phoenix.gateway.messageCreate, {
      before(message) {
        processIncomingMessage(message, false);
      }
    });
  }

  if (phoenix.gateway?.messageUpdate) {
    phoenix.hook(phoenix.gateway.messageUpdate, {
      before(message) {
        processIncomingMessage(message, true);
      }
    });
  }

  if (phoenix.discord && typeof phoenix.discord.onResponse === "function") {
    removers.push(
      phoenix.discord.onResponse({ method: "GET", pathPrefix: "/channels/", pathSuffix: "/messages" }, (res) => {
        if (!settings.enabled || !settings.protectIncoming) return;
        if (res.status < 200 || res.status >= 300) return;
        const list = res.json();
        if (!Array.isArray(list) || list.length === 0) return;

        let batchChanged = false;
        let batchUrls = 0;
        const batchTokens = [];

        for (let i = 0; i < list.length; i++) {
          const msg = list[i];
          const cleaned = sanitizeMessageInPlace(msg);
          if (cleaned.changed) batchChanged = true;
          if (cleaned.urlsCleaned > 0) {
            batchUrls += cleaned.urlsCleaned;
            for (const t of cleaned.strippedTokens) batchTokens.push(t);
            if (msg.id) setBadge(msg.id, cleaned.strippedTokens);
          }
        }

        if (batchUrls > 0) {
          recordStats("in", batchUrls, batchTokens);
        }
        if (batchChanged) {
          return { body: list };
        }
      })
    );
  }

  // ---------------------------------------------------------------------------
  // 9. Message Context Menu Action ("Copy Clean Link") & /clean Slash Command
  // ---------------------------------------------------------------------------
  const collectMessageUrls = (msg) => {
    if (!msg) return [];
    const urls = [];
    const seen = new Set();

    const addFromText = (str) => {
      if (typeof str !== "string" || !/https?:\/\//i.test(str)) return;
      const scanned = sanitizeText(str);
      for (const u of scanned.cleanUrls) {
        if (!seen.has(u)) {
          seen.add(u);
          urls.push(u);
        }
      }
    };

    addFromText(msg.content);
    if (Array.isArray(msg.embeds)) {
      for (const emb of msg.embeds) {
        if (emb && typeof emb.url === "string" && emb.url.startsWith("http")) {
          const c = cleanUrl(emb.url).url;
          if (!seen.has(c)) {
            seen.add(c);
            urls.push(c);
          }
        }
      }
    }
    if (msg.referenced_message) addFromText(msg.referenced_message.content);
    if (Array.isArray(msg.message_snapshots)) {
      for (const snap of msg.message_snapshots) {
        if (snap?.message) addFromText(snap.message.content);
      }
    }
    return urls;
  };

  if (typeof phoenix.ui.addMessageAction === "function") {
    removers.push(
      phoenix.ui.addMessageAction({
        label: "Copy Clean Link",
        visible: (ctx) => collectMessageUrls(ctx.message).length > 0,
        async onPress(ctx) {
          const urls = collectMessageUrls(ctx.message);
          if (urls.length === 0) {
            phoenix.ui.toast("No links found in this message");
            return;
          }
          if (urls.length === 1 || typeof phoenix.ui.choose !== "function") {
            phoenix.ui.copy(urls[0]);
            phoenix.ui.toast("Copied clean link");
            return;
          }
          const options = ["Copy all clean links", ...urls];
          const picked = await phoenix.ui.choose({
            title: "Select clean link to copy",
            options
          });
          if (picked === 0) {
            phoenix.ui.copy(urls.join("\n"));
            phoenix.ui.toast(`Copied ${urls.length} clean links`);
          } else if (picked > 0 && picked <= urls.length) {
            phoenix.ui.copy(urls[picked - 1]);
            phoenix.ui.toast("Copied clean link");
          }
        }
      })
    );
  }

  if (phoenix.commands && typeof phoenix.commands.register === "function") {
    removers.push(
      phoenix.commands.register({
        name: "clean",
        description: "Strip tracking tokens from links before sending, or run `/clean stats`",
        execute(args, ctx) {
          const trimmed = (args || "").trim();
          if (!trimmed || /^stats$/i.test(trimmed)) {
            ctx.reply(
              `**Clean Social Links (${phoenix.platform})**\n` +
                `• Status: ${settings.enabled ? "Active" : "Paused"}\n` +
                `• URLs sanitized: **${stats.urlsCleaned}** (${stats.outgoingCleaned} out / ${stats.incomingCleaned} in)\n` +
                `• Total trackers stripped: **${stats.tokensStripped}**\n` +
                `Usage: \`/clean <url or message>\` to sanitize & post, or send links normally — protection is automatic.`
            );
            return;
          }

          // Force-clean via command even if protectOutgoing is off, while obeying enabled domain rules
          const res = sanitizeText(trimmed);
          if (res.urlsCleaned > 0) {
            recordStats("out", res.urlsCleaned, res.strippedTokens);
            phoenix.ui.toast(`Cleaned ${res.strippedTokens.length} tracker(s)`);
          }
          return res.text;
        }
      })
    );
  }

  phoenix.onUnload(() => {
    for (const remove of removers) {
      try {
        if (typeof remove === "function") remove();
      } catch (_) {}
    }
    try {
      badgeAccessory?.();
    } catch (_) {}
    messageBadges.clear();
  });

  phoenix.log.info(`Clean Social Links v1.0.0 ready on ${phoenix.platform}`);
})();
