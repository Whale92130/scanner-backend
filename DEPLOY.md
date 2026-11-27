# Deploy Alex’s Phone Cleaner scanner

Use the complete [server.mjs](server.mjs) in this folder. The previous backend repository starts `index.js`, which owns the Firestore integration. The new entry point is `server.mjs` and includes the feedback routes and health endpoint from that file.

## Install and test

Copy `server.mjs`, `package.json`, and `package-lock.json` to the root of your existing backend repository. Include `server.test.mjs` to run the mocked tests there. Use Node.js 22 and run the commands from that directory.

```sh
npm ci
npm test
```

If you maintain your original package manifest, keep `express`, `openai`, and `firebase-admin`, and make these changes before regenerating the lockfile.

```sh
npm install google-play-scraper@10.1.4 sharp@^0.34.5
npm pkg set main=server.mjs scripts.start="node server.mjs" engines.node=22.x
npm pkg set scripts.test="node --test"
```

## Update the existing Cloud Run service

1. Keep the current Google Cloud project, Firestore database, and Cloud Run runtime service account. The server uses Application Default Credentials through that service account. Keep `OPENAI_API_KEY` on the existing service, preferably as a Secret Manager reference.
2. Deploy the source directory as a tagged revision with no production traffic. If you use continuous deployment, update its source to these backend files and ensure the build uses the new npm start command. [Cloud Run source deployment](https://docs.cloud.google.com/run/docs/deploying-source-code) · [Node.js buildpack entry point](https://cloud.google.com/docs/buildpacks/nodejs)

```sh
gcloud run deploy scanner-backend --source . --region us-east4 --no-traffic --tag scanner-upgrade --timeout 75s
```

3. On the tagged revision, check `GET /health`, then send a small `POST /scan-apps` batch with a public, recognizable package and a test package that should require verification. Run the same request twice with version and signer details to check the classification cache. Check a known `POST /feedback/batch-lookup` result and confirm the expected service identity is using the existing Firestore project. Also test a scan from an existing Android release, or send a batch of 15 apps using each app's name, package name, and PNG icon. The `/health` route reports configuration. It does not probe Firestore or OpenAI.
4. Route traffic to the tested revision. Published Android clients can keep sending up to 15 apps in their original request format. The updated client sends at most 10 by default.

```sh
gcloud run services update-traffic scanner-backend --region us-east4 --to-tags scanner-upgrade=100
```

The service listens on `0.0.0.0` using the Cloud Run-provided `PORT`, with 8080 as the local fallback.

## Cloud Run settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `OPENAI_API_KEY` | Required | First-party OpenAI API key. Keep it in Cloud Run. |
| `INITIAL_SCAN_MODEL` | `gpt-6-luna` | Initial batched classifier. |
| `ADVANCED_SCAN_MODEL` | `gpt-6.2-sol` | Advanced classifier with Responses API web search. |
| `SCAN_CONFIDENCE_THRESHOLD` | `0.85` | A lower initial confidence triggers verification. |
| `MAX_APPS_PER_REQUEST` | `10` | Maximum batch size for current clients, configurable from 1 to 15. |
| `MAX_LEGACY_APPS_PER_REQUEST` | `15` | Maximum size for the old app-name, package-name, PNG-only format, configurable from 1 to 15. |
| `SCAN_CONCURRENT_BATCHES` | `4` | Active scan requests per instance. One additional legacy request per active slot may wait in the queue. |
| `SCAN_BATCHES_PER_MINUTE` | `60` | Accepted batches per instance per minute. |
| `SCAN_VERIFICATIONS_PER_MINUTE` | `100` | Advanced requests per instance per minute. |
| `SCAN_VERIFICATION_CONCURRENCY` | `8` | Concurrent advanced requests per instance. |
| `SCAN_MAX_VERIFICATIONS_PER_BATCH` | `10` | Maximum apps escalated within one batch. |
| `SCAN_MAX_WEB_SEARCH_CALLS` | `2` | Maximum built-in tool calls per advanced request. |
| `GOOGLE_PLAY_COUNTRY` | `us` | Listing market. |
| `GOOGLE_PLAY_CONCURRENCY` | `6` | Concurrent Play lookups per instance. |
| `GOOGLE_PLAY_REQUESTS_PER_SECOND` | `8` | Maximum Play lookup start rate per instance. |
| `GOOGLE_PLAY_TIMEOUT_MS` | `3500` | Individual Play request timeout. |
| `GOOGLE_PLAY_CACHE_TTL_HOURS` | `12` | Listing cache lifetime. Missing listings expire within one hour. |
| `SCAN_CACHE_TTL_HOURS` | `24` | Classification cache lifetime. Verified unknowns expire within two hours. |
| `SCAN_DB_TIMEOUT_MS` | `1500` | Wait limit for scan cache and feedback database operations. |
| `SCAN_INITIAL_TIMEOUT_MS` | `12000` | Initial Responses request budget, including one retry on HTTP 429 or 503. |
| `SCAN_ADVANCED_TIMEOUT_MS` | `20000` | Per-app advanced job budget after it starts. |
| `SCAN_BATCH_TIMEOUT_MS` | `48000` | Overall scan dependency budget per batch. Legacy requests have at most 40 seconds, including time in the queue, to fit earlier Android client read timeouts. |
| `SCANNER_ADMIN_TOKEN` | Unset | Optional Bearer token for admin feedback and database bypass. |

Configure a Cloud Run maximum instance count and an OpenAI project budget appropriate for your service. The server limits are per instance. The existing mobile admin flow sends a client-side admin flag. Leaving the optional token unset preserves that legacy flow, and Cloud Run access controls still determine who can reach the service. Setting the token requires a trusted admin client to supply it. An older client that requests a bypass without the token can still scan with database checks enabled. The Android app does not embed the token.

## Storage and privacy

The server keeps using the existing `app_feedback` and `feedback_events` Firestore collections. Manual admin overrides and feedback records keep their existing paths and fields. Older package-only community feedback remains visible through the feedback API and is available to the classifier as a lead. It is not reused as a current AI verdict.

The existing Firestore database also stores Play metadata and classifications in `app_scan_cache`. Each cached classification binds to the submitted app’s version, signers, other classification inputs, and the current scan policy. Expired cache entries are ignored. Each package has one current cache record. The server does not persist complete installed-app lists, raw icons, install timestamps, or signing certificate fingerprints. Version and signer details are optional for older clients and required for AI classification cache reuse. A cache identity does not authenticate the installed APK.

The Android scan confirmation discloses the app details sent to the server and the use of OpenAI, Google Play, and online search. Existing monthly users are prompted again before scheduled scans send the new fields. Device install/update times and certificate fingerprints stay out of OpenAI requests. Update the published privacy policy and Play Console Data safety answers to reflect the expanded data flow. [Google Play User Data policy](https://support.google.com/googleplay/android-developer/answer/10144311)

## Verification and limits

Both model pages document Responses support, image input, and Structured Outputs. GPT-6.2 Sol supports web search, and Responses supports capping tool calls and disabling response storage. Test with the project’s actual API key to confirm that project can access both models. [GPT-6 Luna](https://developers.openai.com/api/docs/models/gpt-6-luna) · [GPT-6.2 Sol](https://developers.openai.com/api/docs/models/gpt-6.2-sol) · [Responses API](https://developers.openai.com/api/reference/resources/responses/methods/create) · [Web search](https://developers.openai.com/api/docs/guides/tools-web-search)

`npm test` exercises locally served HTTP requests with mocked OpenAI, Play, and Firestore dependencies. The scraper is unofficial and results depend on listing availability in the configured country. Smoke-test this dependency from the Cloud Run revision. The scanner sends no APKs and does not run binary malware analysis.

Use the Android `AppScanner` log entry to measure end-to-end scan duration, including the 10-second minimum. Cloud Run emits `app_scan_batch` metrics with duration, counts, cache hits, and verification outcomes. Compare a cold scan with a repeat scan on the same phone. Measure both with about 100 apps and record the number escalated to web search. The mocked benchmark measures local processing and the configured lookup pacing. It does not establish live throughput.

## Android files changed

| File | Change |
| --- | --- |
| `ApplicationScanMetadata.kt` | Collects optional PackageManager metadata and excludes the running app and its legacy package by exact identity. |
| `ScanApi.kt` | Sends optional metadata and compressed icons, validates results, and limits concurrent batches. |
| `AppForegroundService.kt`, `AppScanWorker.kt` | Use the shared batching, progress accounting, and minimum scan duration for manual and background scans. |
| `MonthlyScanWorker.kt`, `MonthlyScanTestService.kt` | Use the same scan pipeline for automatic scans and test scans. |
| `MainActivity.kt` | Shows the scan disclosure, refreshes the app list, and presents inconclusive results separately from flagged apps. |
| `ScanDisclosure.kt`, `MonthlyScanStore.kt` | Save the scan disclosure decisions and update monthly scheduling when a user declines. |
| `ScanResultUtils.kt` | Handles inconclusive results, completion summaries, and timing measurements. |
