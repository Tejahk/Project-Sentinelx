# Sentinel X · Browser demo

**GitHub Pages target after publication** · `https://tejahk.github.io/Project-Sentinelx/`

[Desktop capture](portfolio/pages-desktop.png) · [Mobile capture](portfolio/pages-mobile.png) · [Sample report](reports/investigation.pdf) · [Full local application demo](demo.md)

This separate walkthrough runs in the browser. No login, provider keys, backend or installation are needed for visitors to the published page. The production app and its data are separate.

## Try it in 30 seconds

1. Select an event in **ThreatGraph**. Compare its evidence with the account or endpoint node. Select **Open investigation**.
2. Choose **SOAR playbook → Dry run**. Review the proposed local changes and approve or cancel. After approval, use **Review case** to mark it Resolved, add a synthetic note and save.
3. Return to **Command center** to see the counts change. Use **Reset Demo** to restore the original seven cases and 24 events.

For a longer review, run **Password spraying** in the simulation lab. Three accounts share a single source. In **Rule preview**, choose Failed sign-in, threshold 3 and 60 seconds. Compare grouping by account with grouping by IP. The preview counts qualifying windows within each run, across the whole demo. Expand a match to see the records behind it. The MITRE view groups cases by technique.

## Detection quality in one minute

After publication, open [Detection quality](https://tejahk.github.io/Project-Sentinelx/#quality). For local review, [start the static server](#local-preview-and-verification) and open `http://127.0.0.1:8592/#quality`. [Desktop screenshot](portfolio/quality-1440.png) · [Mobile screenshot](portfolio/quality-390.png)

1. **Inspect v1.** The default 300-second window runs on entry. Expand the paced brute-force miss. Five attempts spaced 120 seconds apart span 480 seconds. Only three fit in one window.
2. **Choose v2 and run the benchmark.** A 900-second window catches the slower attempts. Check the benign row of the confusion matrix. An approved VPN switch still looks like an unusual login.
3. **Run v3.** Ten seconds eliminates those false alarms but loses five previously detected threats. Expand the PowerShell burst. Eight events spaced two seconds apart span fourteen seconds. Only six fit. Would better context about authorized activity help more than shortening every window?
4. **Check coverage.** Rules count technique mappings, tests count labelled threat sequences, and caught counts true positives. N/A in the last column means untested. A zero in the last column means tested and missed.

The demo recomputes one decision per sequence from Lab v1 counts and spacing. Each sequence has one correlation group and unique values for any distinct field. The browser compares illustrative window settings against v1, independent of the case queue. It never reads saved rules or activates changes. The [full analyzer](operations.md#detection-quality) can compare actual saved simulation revisions. Neither benchmark estimates production accuracy.

## Boundaries

- All cases and timestamps are synthetic. Each scenario adds a predefined training case and its evidence. The browser exercises a small threshold evaluator. The [Flask demo](demo.md) runs the full detection engine and authorization checks.
- AI guidance is pre-generated example text. Approval changes only browser memory. This illustrates the workflow without server-side enforcement or endpoint actions.
- The PDF is a fixed export of a different synthetic investigation. It does not contain visitor input. Resetting or reloading clears the current session. The demo caps the queue at 40 cases. Use only fictional details.
- Only the four files in the deployment allowlist are published. All assets use relative URLs. The page has no analytics, local storage, service worker or API client. Its content security policy blocks network connections from scripts and form submissions. Like any static host, GitHub Pages receives requests for the files themselves.

## Local preview and verification

From the repository root, serve only the demo directory.

```bash
python3 -m http.server 8592 --bind 127.0.0.1 --directory pages
```

Open **http://127.0.0.1:8592/**. Stop the server with Ctrl+C. For regression testing with the application dependencies, Playwright Python and Chromium installed, run `python tools/check_pages.py`. Use `--capture` to update both analyzer screenshots. The test compares the browser decisions, scores and technique counts with the Python analyzer. It stages only the public files on a loopback server under the project path. It checks the UI at four widths, checks the download against the reviewed PDF and rejects unexpected browser requests.

## Publish only after approval

1. Merge the reviewed branch into `main` after authorization. In repository **Settings → Pages → Build and deployment**, set **Source** to **GitHub Actions**. Leave the default domain for the URL above.
2. In **Actions → Publish Sentinel X demo**, choose **Run workflow**, select **main** and run it only with publication approval. The [workflow](../.github/workflows/pages-demo.yml) has no push or pull-request trigger. It packages only `index.html`, `demo.css`, `demo.js` and `sample.pdf` from `pages/`. Only the publish job receives Pages and OIDC write permissions.
3. Confirm the URL in the deployment output, then test in a signed-out browser. Check graph selection, a simulation, reset and the PDF. Verify there are no requests to application servers. Share the public link only after these checks.
4. To roll back, restore the last reviewed static files through a PR and manually republish from main after approval. To take the site offline, use the repository's Pages unpublish control.
