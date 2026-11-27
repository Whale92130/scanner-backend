import assert from "node:assert/strict";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import { test } from "node:test";
import sharp from "sharp";
import { createApp, readConfig } from "./server.mjs";

const config = { ...readConfig({}), playRequestsPerSecond: 30 };
const unavailable = "Online verification was unavailable.";
const icon = await sharp({
  create: { width: 32, height: 32, channels: 3, background: "#556677" }
}).png().toBuffer();
const iconDataUrl = `data:image/png;base64,${icon.toString("base64")}`;

function app(packageName, appName = packageName, extra = {}) {
  return { appName, packageName, iconDataUrl, versionCode: "5000000000",
    signingCertificateSha256: "a".repeat(64), ...extra };
}

function mockFirestore(seed = {}) {
  const records = new Map(Object.entries(seed));
  const ref = (collection, id) => {
    const key = `${collection}/${id}`;
    return { id, key, get: async () => snapshot({ id, key }) };
  };
  const snapshot = ({ id, key }) => ({
    id, exists: records.has(key), data: () => records.get(key)
  });
  const put = (doc, fields) => records.set(doc.key, { ...records.get(doc.key), ...fields });
  const db = {
    collection(collection) {
      return { doc: id => ref(collection, id),
        add: async fields => put(ref(collection, "event"), fields) };
    },
    getAll: async (...docs) => docs.map(snapshot),
    async runTransaction(work) {
      await work({ get: async doc => snapshot(doc), set: put });
    },
    batch() {
      const changes = [];
      return {
        set(doc, fields, options) {
          assert.deepEqual(options.mergeFields, Object.keys(fields));
          changes.push([doc, fields]);
        },
        async commit() { changes.forEach(([doc, fields]) => put(doc, fields)); }
      };
    }
  };
  return { db, records };
}

function scanRow(item, category = "safe", confidence = 0.97, identityConflict = false) {
  return {
    index: item.index, appName: item.appName, packageName: item.packageName,
    suspicious: ["suspicious", "impersonation", "adware_like"].includes(category),
    category, confidence, identityConflict, reasons: ["Fixture evidence."]
  };
}

function response(rows, packageName) {
  return {
    status: "completed",
    output: packageName ? [{
      type: "web_search_call", status: "completed",
      action: { type: "search", queries: [`"${packageName}" Play developer`] }
    }] : [],
    output_text: JSON.stringify({ results: rows })
  };
}

async function start(t, options = {}) {
  const store = mockFirestore(options.seed);
  const requests = [];
  const play = [];
  const metrics = [];
  const server = createApp({
    db: store.db,
    config: { ...config, ...options.config },
    logger: { info: value => metrics.push(JSON.parse(value)) },
    async lookupPlay(packageName) {
      play.push(packageName);
      if (options.play) return options.play(packageName);
      return { appId: packageName, title: "Official listing", developer: "Example Developer",
        developerId: "123456", description: "a".repeat(1100), adSupported: true };
    },
    client: { responses: { async create(payload) {
      const items = payload.input[0].content.filter(part => part.type === "input_text")
        .map(part => JSON.parse(part.text));
      requests.push({ payload, items });
      if (options.respond) return options.respond(payload, items);
      return response(items.map(item => scanRow(item)), payload.tools ? items[0].packageName : null);
    } } }
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise(resolve => server.close(resolve)));
  const endpoint = `http://127.0.0.1:${server.address().port}`;
  async function request(path, body) {
    const reply = await fetch(endpoint + path, body === undefined ? undefined : {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body)
    });
    return { status: reply.status, body: await reply.json() };
  }
  return { ...store, requests, play, metrics, request,
    scan: (apps, extra) => request("/scan-apps", { apps, ...extra }) };
}

test("classifies a mixed batch, escalates only qualifying rows, and restores exact input order", async t => {
  const fixtures = [
    [app("com.android.chrome", "Chrome"), "safe"],
    [app("com.mcdonalds.app", "McDonald's"), "safe"],
    [app("com.king.candycrushsaga", "Candy Crush Saga"), "safe"],
    [app("com.openai.chatgpt", "ChatGPT"), "safe"],
    [app("dev.example.quickclean", "Quick Virus Cleaner"), "adware_like"],
    [app("com.android.chrome.copy", "Chrome"), "impersonation"],
    [app("android", "Android system", { isSystemApp: true }), "safe"],
    [app("dev.example.unknown"), "unknown"],
    [app("dev.example.mismatch", "Trusted Brand"), "safe", 0.96, true],
    [app("dev.example.permissions", "Utility", {
      requestedPermissions: ["android.permission.READ_SMS", "android.permission.SYSTEM_ALERT_WINDOW"],
      grantedPermissions: ["android.permission.READ_SMS"]
    }), "safe", 0.8]
  ];
  const byPackage = new Map(fixtures.map(([entry, ...outcome]) => [entry.packageName, outcome]));
  const h = await start(t, {
    play(packageName) {
      if (packageName === "android") throw Object.assign(new Error("Missing"), { status: 404 });
      return { appId: packageName, title: "Store Title", developer: "Store Developer",
        developerId: "dev123", description: "a".repeat(1100), adSupported: true };
    },
    respond(payload, items) {
      if (payload.tools) {
        assert.equal(payload.tool_choice, "required");
        assert.equal(payload.max_tool_calls, 2);
        assert.deepEqual(payload.tools, [{ type: "web_search", search_context_size: "low" }]);
        const [entry] = items;
        assert.equal(payload.model, "gpt-6.2-sol");
        const category = entry.packageName.endsWith(".mismatch") ? "impersonation"
          : entry.packageName.endsWith(".permissions") ? "suspicious" : byPackage.get(entry.packageName)[0];
        return response([scanRow(entry, category)], entry.packageName);
      }
      assert.equal(payload.model, "gpt-6-luna");
      assert.deepEqual(payload.reasoning, { effort: "low" });
      assert.equal(payload.store, false);
      assert.equal(payload.text.format.strict, true);
      return response(items.map(item => scanRow(item, ...byPackage.get(item.packageName))).reverse());
    }
  });
  const { status, body } = await h.scan(fixtures.map(([item]) => item));
  assert.equal(status, 200);
  assert.deepEqual(body.results.map(item => item.packageName), fixtures.map(([item]) => item.packageName));
  assert.deepEqual(body.results.map(item => item.category),
    ["safe", "safe", "safe", "safe", "adware_like", "impersonation", "safe", "unknown", "impersonation", "suspicious"]);
  assert.equal(body.results[7].suspicious, false);
  assert.deepEqual(Object.keys(body.results[0]).sort(),
    ["appName", "category", "confidence", "packageName", "reasons", "suspicious"]);
  assert.equal(h.requests.length, 6);
  assert.deepEqual(h.play.sort(), fixtures.map(([item]) => item.packageName).sort());
  const initial = h.requests[0];
  assert.equal(initial.items[6].googlePlay, null);
  assert.equal(initial.items[0].googlePlay.description.length, 900);
  assert.equal(initial.items[0].googlePlay.containsAds, true);
  assert.equal(initial.items[9].installed.grantedPermissions.length, 1);
  assert.equal(initial.items[0].installed.signingCertificateSha256, undefined);
  assert.ok(initial.payload.input[0].content.filter(part => part.type === "input_image")
    .every(part => part.detail === "low"));
  const conflict = h.requests.find(({ payload, items }) =>
    payload.tools && items[0].packageName.endsWith(".mismatch"));
  assert.equal(conflict.payload.input[0].content.find(part => part.type === "input_image").detail, "high");
});

test("keeps initial judgments when Play or individual online verification fails", async t => {
  const h = await start(t, {
    play() { throw new Error("Play unavailable"); },
    respond(payload, items) {
      const [item] = items;
      if (!payload.tools) return response(items.map((entry, i) =>
        scanRow(entry, i === 0 ? "adware_like" : "safe", 0.7)));
      if (item.packageName.endsWith(".a")) throw Object.assign(new Error("Busy"), { status: 503 });
      return response([scanRow(item, "safe")]);
    }
  });
  const apps = [app("dev.example.a"), app("dev.example.b")];
  const { status, body } = await h.scan(apps);
  assert.equal(status, 200);
  assert.deepEqual(body.results.map(row => [row.category, row.confidence, row.reasons.at(-1)]),
    [["adware_like", 0.7, unavailable], ["safe", 0.7, unavailable]]);
  assert.equal(h.requests.length, 3);
  assert.equal(h.records.size, 0);
});

test("reuses Firestore classifications only for fresh matching versions and signers", async t => {
  const h = await start(t, { seed: {
    "app_feedback/dev.example.admin": { appName: "Locked", packageName: "dev.example.admin",
      suspicious: false, category: "safe", adminSafeLocked: true },
    "app_feedback/dev.example.feedback": { appName: "Flagged", packageName: "dev.example.feedback",
      suspicious: true, category: "suspicious", notes: ["Existing feedback"] }
  } });
  const stable = app("dev.example.feedback");
  const locked = app("dev.example.admin");
  await h.scan([stable, locked]);
  assert.equal(h.requests[0].items[0].communityFlag, true);
  assert.equal(h.requests[0].items.length, 1);
  await h.scan([stable, locked]);
  assert.equal(h.requests.length, 1);
  assert.equal(h.metrics.at(-1).cacheHits, 1);
  await h.scan([{ ...stable, versionCode: "5000000001" }]);
  await h.scan([{ ...stable, versionCode: "5000000001", signingCertificateSha256: "b".repeat(64) }]);
  h.records.get("app_scan_cache/dev.example.feedback").classification.at = 0;
  await h.scan([{ ...stable, versionCode: "5000000001", signingCertificateSha256: "b".repeat(64) }]);
  assert.equal(h.requests.length, 4);
  assert.equal(h.play.length, 1);
  const lookup = await h.request("/feedback/batch-lookup", { packageNames: [stable.packageName, locked.packageName] });
  assert.deepEqual(lookup.body.results, {
    "dev.example.feedback": { isFlagged: true, isAdminSafe: false },
    "dev.example.admin": { isFlagged: false, isAdminSafe: true }
  });
  const feedback = await h.request("/feedback/dev.example.feedback");
  assert.deepEqual(feedback.body.feedback.notes, ["Existing feedback"]);
  const write = await h.request("/feedback", { appName: "Locked", packageName: locked.packageName,
    suspicious: true, userDecision: "user_marked_bad", isAdmin: false });
  assert.equal(write.body.ignoredDueToAdminLock, true);
  assert.equal(h.records.get("feedback_events/event").savedAdminSafeLocked, true);
  assert.equal(h.records.get("app_feedback/dev.example.admin").category, "safe");
});

test("accepts legacy payloads and rejects invalid counts, identities, metadata and images", async t => {
  const h = await start(t);
  const legacy = { appName: "Legacy", packageName: "dev.example.legacy", iconDataUrl };
  assert.equal((await h.scan([legacy])).status, 200);
  const webp = await sharp(icon).webp().toBuffer();
  assert.equal((await h.scan([{ ...legacy, iconDataUrl: `data:image/webp;base64,${webp.toString("base64")}` }])).status, 200);
  assert.equal((await h.scan([legacy, legacy])).body.results.length, 2);
  assert.equal((await h.scan([{ appName: "No icon", packageName: "dev.example.noicon" }])).status, 200);
  const limit = await h.scan(Array(11).fill(app("dev.example.modern")));
  assert.equal(limit.status, 400);
  assert.equal(limit.body.maxApps, 10);
  for (const invalid of [
    { ...legacy, packageName: "invalid/path" },
    { ...legacy, iconDataUrl: "https://example.org/icon.png" },
    { ...legacy, iconDataUrl: "data:image/png;base64,dGV4dA==" },
    { ...legacy, iconDataUrl: iconDataUrl.replace("image/png", "image/jpeg") },
    { ...legacy, iconDataUrl: `data:image/png;base64,${Buffer.alloc(129 * 1024).toString("base64")}` },
    { ...legacy, versionCode: -5 },
    { ...legacy, signingCertificateSha256: "bad" },
    { ...legacy, isSystemApp: "yes" },
    { ...legacy, requestedPermissions: ["${not-a-permission}"] }
  ]) assert.equal((await h.scan([invalid])).status, 400);
});

test("accepts a released Android client's 15-app scan and keeps the modern limit at 10", async t => {
  const h = await start(t);
  const apps = Array.from({ length: 15 }, (_, i) => ({
    appName: `Legacy app ${i}`, packageName: `dev.example.legacy${i}`, iconDataUrl
  }));
  const { status, body } = await h.scan(apps, { bypassDatabaseCheck: false });
  assert.equal(status, 200);
  assert.deepEqual(body.results.map(row => [row.appName, row.packageName]), apps.map(row => [row.appName, row.packageName]));
  for (const result of body.results) {
    assert.deepEqual(Object.keys(result).sort(), ["appName", "category", "confidence", "packageName", "reasons", "suspicious"]);
  }
  assert.equal(h.requests.length, 1);
  assert.equal(h.requests[0].items.length, 15);
  const missingFlag = await h.scan(apps);
  assert.equal(missingFlag.status, 200);
  const oversizedLegacy = await h.scan([...apps, apps[0]]);
  assert.equal(oversizedLegacy.status, 400);
  assert.equal(oversizedLegacy.body.maxApps, 15);
  const mixedBatch = await h.scan([app("dev.example.modern"), ...apps.slice(0, 10)]);
  assert.equal(mixedBatch.status, 400);
  assert.equal(mixedBatch.body.maxApps, 10);
});

test("queues five concurrent scans from a released background worker without exceeding active capacity", async t => {
  let active = 0;
  let peak = 0;
  const batches = Array.from({ length: 5 }, (_, batch) =>
    Array.from({ length: 5 }, (_, i) => ({
      appName: `Legacy ${batch}-${i}`, packageName: `dev.example.legacy${batch}.app${i}`, iconDataUrl
    }))
  );
  const seed = Object.fromEntries(batches.flat().map(({ packageName, appName }) => [
    `app_scan_cache/${packageName}`,
    { play: { country: "us", at: Date.now(), details: { title: appName } } }
  ]));
  const h = await start(t, {
    seed,
    async respond(_payload, items) {
      active++;
      peak = Math.max(peak, active);
      await sleep(140);
      active--;
      return response(items.map(item => scanRow(item)));
    }
  });
  const replies = await Promise.all(batches.map(apps => h.scan(apps)));
  assert.deepEqual(replies.map(({ status }) => status), [200, 200, 200, 200, 200]);
  assert.ok(replies.every(({ body }) => body.results.length === 5));
  assert.equal(peak, 4);
  assert.equal(h.requests.length, 5);
});

test("allows a legacy scan with an unauthorized bypass flag while keeping database checks enabled", async t => {
  const packageName = "dev.example.admin";
  const h = await start(t, {
    config: { adminToken: "test-token" },
    seed: {
      [`app_feedback/${packageName}`]: { appName: "Managed app", packageName, adminSafeLocked: true }
    }
  });
  const { status, body } = await h.scan([{ appName: "Managed app", packageName, iconDataUrl }], {
    bypassDatabaseCheck: true
  });
  assert.equal(status, 200);
  assert.deepEqual(body.results[0].reasons, ["An admin marked this app as safe."]);
  assert.equal(h.requests.length, 0);
  assert.equal((await h.scan([app(packageName)], { bypassDatabaseCheck: true })).status, 403);
});

test("handles wrong model identities, refusal, incomplete output and malformed JSON", async t => {
  let failure = 0;
  const h = await start(t, {
    respond(payload, items) {
      const [item] = items;
      if (payload.tools) return response([scanRow(item, "unknown", 0.5)], "dev.example.wrong");
      switch (failure++) {
        case 0: return response([{ ...scanRow(item), packageName: "dev.example.wrong" }]);
        case 1: return response([]);
        case 2: return { status: "completed", output: [{ content: [{ type: "refusal" }] }] };
        case 3: return { status: "incomplete", output: [] };
        case 4: return { status: "completed", output: [], output_text: "{" };
        default: return response([{ ...scanRow(item), confidence: 1.2 }]);
      }
    }
  });
  for (let i = 0; i < 6; i++) {
    const { body, status } = await h.scan([app("dev.example.case" + i)]);
    assert.equal(status, 200);
    assert.equal(body.results[0].packageName, "dev.example.case" + i);
    assert.equal(body.results[0].category, "unknown");
    assert.equal(body.results[0].reasons.at(-1), unavailable);
  }
});

test("bounds concurrent requests and per-batch verification", async t => {
  const h = await start(t, {
    config: { activeBatches: 1, maxVerifications: 1 },
    async respond(payload, items) {
      await sleep(30);
      return response(items.map(item => scanRow(item, "suspicious")), payload.tools ? items[0].packageName : null);
    }
  });
  const scan = [app("dev.example.one"), app("dev.example.two")];
  const replies = await Promise.all([h.scan(scan), h.scan(scan)]);
  assert.deepEqual(replies.map(reply => reply.status).sort(), [200, 429]);
  assert.equal(replies.find(reply => reply.status === 200).body.results[1].reasons.at(-1), unavailable);
  assert.equal(h.requests.length, 2);
});

test("measures cold and warm 100-app batches with three concurrent clients and mocked dependencies", async t => {
  const h = await start(t, { config: { playRequestsPerSecond: readConfig({}).playRequestsPerSecond },
    async respond(payload, items) {
      await sleep(payload.tools ? 30 : 20);
      return response(items.map((item, index) => scanRow(item, index === 0 ? "suspicious" : "safe")),
        payload.tools ? items[0].packageName : null);
    } });
  const batches = Array.from({ length: 10 }, (_, batch) => Array.from({ length: 10 },
    (_, index) => app(`dev.example.b${batch}.app${index}`)));
  async function run() {
    const startTime = performance.now();
    let next = 0;
    await Promise.all(Array.from({ length: 3 }, async () => {
      for (let i = next++; i < batches.length; i = next++) {
        const { status, body } = await h.scan(batches[i]);
        assert.equal(status, 200);
        assert.equal(body.results.length, 10);
      }
    }));
    return Math.round(performance.now() - startTime);
  }
  const coldMs = await run();
  const calls = h.requests.length;
  const warmMs = await run();
  assert.equal(calls, 20);
  assert.equal(h.requests.length, calls);
  assert.equal(h.play.length, 100);
  t.diagnostic(`100 apps, mocked benchmark: cold ${coldMs} ms, warm ${warmMs} ms (excludes Android's minimum scan duration)`);
});
